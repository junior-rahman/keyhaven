# Keyhaven (working name)

A local-first password manager for Windows 11, Android, and Chrome/Edge with an AI-safe MCP connector where **only the Rust core holds vault keys** and **Windows Hello / user presence gates secret access**.

- **Architecture & Roadmap:** [`docs/PLAN.md`](docs/PLAN.md)
- **Non-negotiable engineering rules:** [`CLAUDE.md`](CLAUDE.md)
- **Decisions log:** [`docs/DECISIONS.md`](docs/DECISIONS.md)
- **Progress log:** [`docs/PROGRESS.md`](docs/PROGRESS.md)
- **Release checklist:** [`docs/RELEASE.md`](docs/RELEASE.md)

## Architecture

- **`crates/kh-core`** — Argon2id + BLAKE2b KDF (`256 MiB`, `3` passes default; downgrades `< 64 MiB` or `< 3` passes refused), XChaCha20-Poly1305 AEAD, rollback-proof sealed manifest & hash-chained audit log, PSL domain matching (`psl`), approval broker, and encrypted zero-knowledge sync client (`SyncTransport`).
- **`crates/kh-win`** — The only crate allowed `unsafe` (`#![cfg(windows)]`). Implements Windows Hello verification (`UserConsentVerifierInterop` + key signing), `S-1-5-32-544` / `S-1-5-18` user-only pipe DACLs, clipboard monitor exclusion (`ExcludeClipboardContentFromMonitorProcessing`), Toolhelp parent chain resolution, and Authenticode signature verification (`WinVerifyTrust`).
- **`crates/kh-ipc`** — Local named-pipe / Unix-socket JSON-RPC server restricted to 8 non-privileged methods (`hello.start`, `hello.finish`, `status`, `items.search`, `fill.request`, `reveal.request`, `generate`, `items.write`), mutual HMAC proof handshake (`kh/v1/core`, `kh/v1/client`), per-client profiles/scopes, and `PeerAllowlist`.
- **`crates/kh-cli` (`kh`)** & **`crates/kh-native-host`** — Stateless thin pipe clients for CLI use and Chrome/Edge Native Messaging (`frameId: 0` tab-bound fill + one-time `XXXX-XXXX` extension pairing).
- **`crates/kh-ffi` & `apps/android`** — UniFFI 0.32 bindings exposing `Vault`, Keystore device unlock, native Android app package + SHA-256 certificate digest + Digital Asset Links matching, and browser compatibility allowlists for Jetpack Compose (Galaxy Z Fold 7 dual-pane posture), `AutofillService`, and Credential Manager.
- **`apps/desktop`** — Tauri 2 desktop host running `CoreRuntime` with built-in approval window, activity log, pairing profile controls, and per-machine NSIS/WiX Windows installer configuration (`C:\Program Files\Keyhaven`).
- **`apps/extension`** — Manifest V3 Chrome/Edge extension (`all_frames: false`, origin re-check after IPC to stop navigation races).
- **`apps/mcp-server` & `services/relay`** — Thin MCP servers (`search_items`, `fill_login`, `reveal_field`, `generate_password`, `save_login`, `update_item`, remote `get_totp` with MRTR elicitation and push approvals) backed by external RFC 7662 OAuth introspection and an outbound WebSocket device link.
- **`services/sync-server`** — Zero-knowledge sync API (`scrypt` hashed verifiers, deterministic HMAC fake prelogin, 409 `seq`/`ver` rollback enforcement, rate limiting).

## Threat Model

This matches the implemented codebase and [`docs/PLAN.md`](docs/PLAN.md) §4:

### Protects against
- **Disk & sync server compromise:** Secrets never leave `kh-core` unencrypted. Rows are individually wrapped under random per-item keys using XChaCha20-Poly1305 with version-bound AAD (`kh/v1/item/...`). `services/sync-server` stores ciphertext blobs and `scrypt`-salted verifier hashes only.
- **Database rollback & log truncation:** Every live and deleted item + sealed doc hash/version is committed inside an encrypted monotonic `manifest` (`counter`), and audit records form a keyed BLAKE2b MAC chain anchored in the manifest. Stale `If-Match` / `ver <= current.ver` sync pushes return `409`.
- **Hijacked or prompt-injected AI agents:** AI tools (`@keyhaven/mcp-server` and `services/relay`) run outside `kh-core` without keys. Items default to `ai.visible = false`; all fill/reveal/totp/write/update requests pass through `policy::decide` -> in-app `ApprovalBroker` + Windows Hello presence (`ApprovalRequest`), returning `not_found` or `denied` rather than leaking secrets, and `fill_login` dispatches secrets directly to the browser extension without passing passwords back to the LLM.
- **Same-user pipe squatters & unauthorized processes:** `kh-ipc` binds user-only DACL pipes, verifies client PID + executable path + Authenticode signature + browser ancestor chain (`PeerAllowlist::default_windows_install`), and completes a challenge-response HMAC handshake where the pairing token never crosses the wire. No approve/unlock/export/settings/delete RPC method exists on the pipe.
- **Phishing look-alikes & shared hosting subdomains:** URL matching uses Mozilla's Public Suffix List (`psl`, including private suffixes like `github.io`), exact host fallback for bare hosts/IPs, origin binding (`tabOrigin`) before and after user approval, and strict `frameId: 0` MV3 filling.
- **Clipboard history & cloud sync leaks:** Desktop clipboard copies set `ExcludeClipboardContentFromMonitorProcessing` (`CanUploadToCloudClipboard = 0`) and auto-clear after 30 seconds.

### Cannot stop (documented operational boundaries)
- **Same-user malware with debugger/injection or PPID-spoofing rights while unlocked:** If malicious code executes as your Windows user with process-injection (`OpenProcess(PROCESS_VM_READ)` / `CreateRemoteThread`) or `PROCESS_CREATE_PROCESS` rights on a running `chrome.exe`/`msedge.exe` while the vault is unlocked, Standard mode cannot block it from spoofing a browser parent or reading in-memory state (`Extension fill` is `Open` in Standard mode). Enabling **Strict mode** enforces Windows Hello verification on every extension fill and write.
- **User-approved phishing/social engineering:** If the user explicitly clicks Approve and completes Windows Hello after reading a misleading target or reason, Keyhaven honors that approval.
- **Compromised OS, Windows Hello, or browser:** Keyhaven relies on Windows 11, TPM/Hello verification, and Chrome/Edge/Android WebView/Keystore integrity.
- **Unsandboxed native Windows AI clients:** Claude Code's built-in sandbox runs on macOS/Linux/WSL2, **not** native Windows (`PLAN.md` §2/#15). Run AI agent sessions inside WSL2 or treat native Windows agents as untrusted processes constrained to their pairing profile scopes (`PeerAllowlist` requires per-machine `C:\Program Files\Keyhaven` + Authenticode checks).
- **Unavailable Windows Hello hardware:** If TPM/biometrics are unavailable or not enabled on a host, gated operations fail closed or require master-password verification; non-Windows desktop stubs return `false` for presence checks.

### Protection levels (`Standard` vs `Strict`)

| Action | Standard (default) | Strict |
|---|---|---|
| User clicks in Desktop UI | Allowed while unlocked | Windows Hello every time |
| Browser Extension fill initiated by user | Allowed while unlocked | Windows Hello |
| CLI (`kh`) secret read | Windows Hello (5 min console grant) | Windows Hello every time (no grant) |
| AI `fill_login` / `reveal_field` / `get_totp` / `save_login` / `update_item` | Windows Hello every time | Windows Hello every time |

## Quick Verification

```bash
# Rust workspace (run format, lints, Windows cross-check, unit/integration/attack/memory tests, cargo-deny)
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p kh_win --target x86_64-pc-windows-msvc --all-targets -- -D warnings
cargo test --workspace
cargo deny check

# TypeScript workspace (build desktop + extension, lint, typecheck, Vitest suites, prod audit, SBOM)
pnpm --filter @keyhaven/desktop build
pnpm --filter @keyhaven/extension build
pnpm -r lint && pnpm -r typecheck && pnpm -r test
pnpm audit --prod
node scripts/generate-sbom.mjs --out keyhaven-sbom.cdx.json
```
