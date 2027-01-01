use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::sync::Mutex;
use std::time::Duration;
use tokio::time::{Instant, timeout};

#[derive(Clone, Debug)]
pub struct ApprovalRequest {
    pub profile: String,                // pairing profile id (rate-limited per profile)
    pub action: &'static str,           // "fill", "totp", "reveal", "update", "create", "cli", "pair"
    pub peer: String,                   // verified by OS: program, signer, what launched it
    pub item_title: Option<String>,     // read from the vault, never from the caller
    pub target: Option<String>,         // the browser tab's real origin, or the field name
    pub reason_from_ai: Option<String>, // untrusted; shown as "from the AI, not verified"
}

impl ApprovalRequest {
    /// One line shown inside the Windows Hello dialog itself.
    pub fn summary(&self) -> String {
        let item = self.item_title.as_deref().unwrap_or("Keyhaven");
        match &self.target {
            Some(target) => format!("Approve {} of {} at {} for {}", self.action, item, target, self.peer),
            None => format!("Approve {} of {} for {}", self.action, item, self.peer),
        }
    }
}

/// The approval window. Resolves to true when you click Approve, false on Deny.
pub trait Prompt: Send + Sync {
    fn ask(&self, req: &ApprovalRequest) -> impl Future<Output = bool> + Send;
}

/// Windows Hello on the desktop, BiometricPrompt on Android. Always called by the core itself.
pub trait Presence: Send + Sync {
    fn verify(&self, message: &str) -> impl Future<Output = bool> + Send;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Approved,
    Denied,
    Expired,
    RateLimited,
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_pending: usize, // 3
    pub per_window: usize,  // 10
    pub window: Duration,   // 10 minutes
    pub ttl: Duration,      // 45 seconds
}

impl Default for Limits {
    fn default() -> Self {
        Self { max_pending: 3, per_window: 10, window: Duration::from_secs(600), ttl: Duration::from_secs(45) }
    }
}

#[derive(Default)]
struct State {
    pending: usize,
    recent: HashMap<String, VecDeque<Instant>>,
    blocked_until: Option<Instant>,
}

struct PendingGuard<'a>(&'a Mutex<State>);

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut s) = self.0.lock() {
            s.pending = s.pending.saturating_sub(1);
        }
    }
}

pub struct ApprovalBroker<U: Prompt, P: Presence> {
    ui: U,
    presence: P,
    limits: Limits,
    state: Mutex<State>,
}

impl<U: Prompt, P: Presence> ApprovalBroker<U, P> {
    pub fn new(ui: U, presence: P, limits: Limits) -> Self {
        Self { ui, presence, limits, state: Mutex::new(State::default()) }
    }

    /// Blocks all approval requests for `duration` ("Block AI for 10 minutes").
    pub fn block_ai_for(&self, duration: Duration) {
        let mut s = self.state.lock().unwrap();
        s.blocked_until = Some(Instant::now() + duration);
    }

    /// Returns true while the temporary AI block window is active.
    pub fn is_ai_blocked(&self) -> bool {
        let s = self.state.lock().unwrap();
        s.blocked_until.is_some_and(|until| Instant::now() < until)
    }

    /// Returns the number of currently in-flight approval prompts.
    pub fn pending_count(&self) -> usize {
        self.state.lock().unwrap().pending
    }

    /// Approved only when you clicked Approve in the Keyhaven window and then passed Windows Hello.
    /// Both run inside this process within `limits.ttl`, and no pipe method can settle an approval.
    pub async fn request(&self, req: ApprovalRequest) -> Outcome {
        if self.is_ai_blocked() {
            return Outcome::Denied;
        }
        if !self.admit(&req.profile) {
            return Outcome::RateLimited; // the caller also raises one "burst blocked" alert and logs it
        }
        self.run_prompt_and_presence(&req).await
    }

    /// Strict-mode owner presence check: bypasses AI kill-switch/rate limits while still requiring
    /// explicit desktop confirmation + Windows Hello presence.
    pub async fn request_owner_presence(&self, req: ApprovalRequest) -> Outcome {
        self.run_prompt_and_presence(&req).await
    }

    async fn run_prompt_and_presence(&self, req: &ApprovalRequest) -> Outcome {
        let _guard = PendingGuard(&self.state);
        let result = timeout(self.limits.ttl, async {
            if !self.ui.ask(req).await {
                return Outcome::Denied;
            }
            if self.presence.verify(&req.summary()).await { Outcome::Approved } else { Outcome::Denied }
        })
        .await;
        match result {
            Ok(outcome) => outcome,
            Err(_) => Outcome::Expired,
        }
    }

    fn admit(&self, profile: &str) -> bool {
        let mut s = self.state.lock().unwrap();
        if s.pending >= self.limits.max_pending {
            return false;
        }
        let now = Instant::now();
        let queue = s.recent.entry(profile.to_string()).or_default();
        while queue.front().is_some_and(|t| now.duration_since(*t) > self.limits.window) {
            queue.pop_front();
        }
        if queue.len() >= self.limits.per_window {
            return false;
        }
        queue.push_back(now);
        s.pending += 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Ui(Option<bool>); // None = nobody answers
    impl Prompt for Ui {
        async fn ask(&self, _req: &ApprovalRequest) -> bool {
            match self.0 {
                Some(answer) => answer,
                None => std::future::pending().await,
            }
        }
    }

    struct DelayedHello {
        delay: Duration,
        answer: bool,
        hits: Arc<AtomicUsize>,
    }
    impl Presence for DelayedHello {
        async fn verify(&self, _message: &str) -> bool {
            self.hits.fetch_add(1, Ordering::SeqCst);
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
            self.answer
        }
    }

    struct Hello(bool, Arc<AtomicUsize>);
    impl Presence for Hello {
        async fn verify(&self, _message: &str) -> bool {
            self.1.fetch_add(1, Ordering::SeqCst);
            self.0
        }
    }

    fn req_for(profile: &str) -> ApprovalRequest {
        ApprovalRequest {
            profile: profile.into(),
            action: "fill",
            peer: "Claude (Anthropic, PBC)".into(),
            item_title: Some("GitHub".into()),
            target: Some("github.com".into()),
            reason_from_ai: None,
        }
    }

    fn req() -> ApprovalRequest {
        req_for("claude-code")
    }

    fn limits() -> Limits {
        Limits { max_pending: 3, per_window: 10, window: Duration::from_secs(600), ttl: Duration::from_secs(45) }
    }

    #[tokio::test(start_paused = true)]
    async fn approval_needs_the_click_and_the_gesture() {
        let hits = Arc::new(AtomicUsize::new(0));
        let both = ApprovalBroker::new(Ui(Some(true)), Hello(true, hits.clone()), limits());
        assert_eq!(both.request(req()).await, Outcome::Approved);

        let no_gesture = ApprovalBroker::new(Ui(Some(true)), Hello(false, hits.clone()), limits());
        assert_eq!(no_gesture.request(req()).await, Outcome::Denied);

        let before = hits.load(Ordering::SeqCst);
        let denied = ApprovalBroker::new(Ui(Some(false)), Hello(true, hits.clone()), limits());
        assert_eq!(denied.request(req()).await, Outcome::Denied);
        assert_eq!(hits.load(Ordering::SeqCst), before, "Hello is never shown after Deny");

        let ignored = ApprovalBroker::new(Ui(None), Hello(true, hits.clone()), limits());
        assert_eq!(ignored.request(req()).await, Outcome::Expired); // 45 s pass on the paused clock
        assert_eq!(req().summary(), "Approve fill of GitHub at github.com for Claude (Anthropic, PBC)");
    }

    #[tokio::test(start_paused = true)]
    async fn bursts_are_cut_off() {
        let broker = ApprovalBroker::new(Ui(Some(false)), Hello(true, Arc::new(AtomicUsize::new(0))), limits());
        for _ in 0..10 {
            assert_eq!(broker.request(req()).await, Outcome::Denied);
        }
        assert_eq!(broker.request(req()).await, Outcome::RateLimited); // the 11th inside ten minutes
        tokio::time::advance(Duration::from_secs(601)).await;
        assert_eq!(broker.request(req()).await, Outcome::Denied); // the window has moved on
    }

    #[tokio::test(start_paused = true)]
    async fn rate_limits_are_per_profile() {
        let broker = ApprovalBroker::new(Ui(Some(false)), Hello(true, Arc::new(AtomicUsize::new(0))), limits());
        for _ in 0..10 {
            assert_eq!(broker.request(req_for("claude-code")).await, Outcome::Denied);
        }
        assert_eq!(broker.request(req_for("claude-code")).await, Outcome::RateLimited);
        // A separate profile still has its own quota.
        assert_eq!(broker.request(req_for("claude-desktop")).await, Outcome::Denied);
    }

    #[tokio::test(start_paused = true)]
    async fn dropped_future_releases_pending_slot() {
        let broker = Arc::new(ApprovalBroker::new(Ui(None), Hello(true, Arc::new(AtomicUsize::new(0))), limits()));
        {
            let fut = broker.request(req());
            tokio::pin!(fut);
            let _ = tokio::time::timeout(Duration::from_millis(10), &mut fut).await;
        }
        assert_eq!(broker.pending_count(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn ttl_covers_presence_wait() {
        let hits = Arc::new(AtomicUsize::new(0));
        let broker = ApprovalBroker::new(
            Ui(Some(true)),
            DelayedHello { delay: Duration::from_secs(46), answer: true, hits },
            limits(),
        );
        assert_eq!(broker.request(req()).await, Outcome::Expired);
    }

    #[tokio::test(start_paused = true)]
    async fn block_ai_for_denies_until_expiry() {
        let hits = Arc::new(AtomicUsize::new(0));
        let broker = ApprovalBroker::new(Ui(Some(true)), Hello(true, hits.clone()), limits());
        broker.block_ai_for(Duration::from_secs(600));
        assert!(broker.is_ai_blocked());
        assert_eq!(broker.request(req()).await, Outcome::Denied);
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        tokio::time::advance(Duration::from_secs(601)).await;
        assert!(!broker.is_ai_blocked());
        assert_eq!(broker.request(req()).await, Outcome::Approved);
    }
}
