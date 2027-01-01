# Decisions

Each entry records a choice not spelled out in `docs/PLAN.md`, or a place where the work diverged from it.
Newest last. Don't edit old entries; add a new one that supersedes them.

## Phase 0

### D-001 Pin the Rust toolchain to 1.97.0
`rust-toolchain.toml` pins 1.97.0 with rustfmt and clippy, plus the `x86_64-pc-windows-msvc` target so kh-win can be type-checked from Linux.
Every machine and CI runner gets the same compiler and lints. Bump it deliberately, in its own commit.

### D-002 rustfmt: `max_width = 120`, `use_small_heuristics = "Max"`
This matches the hand-off code's style with the fewest reflows. It was applied once in its own commit (`style: apply rustfmt`), with no behaviour change.

### D-003 Workspace lints are actually enforced
`unsafe_code = "deny"` was declared in `[workspace.lints]`, but no crate opted in, so it wasn't applied.
- kh-core and kh-ffi now set `[lints] workspace = true`.
- `clippy::undocumented_unsafe_blocks = "deny"` enforces CLAUDE.md rule 6 mechanically.
- Cargo can't override a single inherited lint, so kh-win declares its own set. It allows `unsafe`, and denies `unsafe_op_in_unsafe_fn` and undocumented unsafe blocks.

### D-004 kh-win compiles to an empty crate off Windows
kh-win's dependencies are under `[target.'cfg(windows)'.dependencies]`, and `src/lib.rs` is `#![cfg(windows)]`.
This lets `cargo clippy/test --workspace` (the CLAUDE.md commands) run on Linux, so `default-members` was removed.
Callers must also gate their use of kh-win with `cfg(windows)`.

### D-005 kh-win: `windows-future` pinned to 0.3.2
- The hand-off depended on `windows-future = "0.100.0"`, which is built on `windows-core` 0.100.
- `windows` 0.62.2 uses `windows-core` 0.62 and `windows-future` 0.3.2.
- As a result, the `IAsyncOperation` returned by `RequestVerificationForWindowAsync` and the one the code named were different types. Every Hello call failed the `RuntimeType` / `Interface` trait bounds.
- The fix depends on `windows-future` 0.3.2, the exact version `windows` 0.62.2 re-uses. `windows` 0.62 doesn't re-export it.
- In the same commit, each `unsafe` block in `peer.rs` and `hello.rs` was narrowed to the one FFI call it wraps, with a `// SAFETY:` comment. Same calls, order and error handling.

Verified with `cargo clippy -p kh_win --target x86_64-pc-windows-msvc --all-targets -- -D warnings`. Linking and running need the Windows CI job.

### D-006 Licenses: allow MPL-2.0; our crates are private and unlicensed for now
- UniFFI (PLAN.md §3) is MPL-2.0. That is file-level copyleft and only matters if we modify UniFFI's own source files. It is allowed in `deny.toml`.
- Our crates are `publish = false`, and cargo-deny skips private crates in the license check.
- **Open:** choose a project license before any public release (Phase 8).

### D-007 TypeScript toolchain
- **Node:** 24 LTS in CI (`.nvmrc`), with `engines.node >= 22.13` so Node 22 still works locally. Vitest 5 and ESLint 10 both require ≥ 22.12/22.13.
- **TypeScript:** 6.0.3, not 7.x, because typescript-eslint 8.72 supports `typescript < 6.1`.
- **Dependency pins:** all dependencies are exact (`save-exact`). pnpm `minimumReleaseAge` is 7 days as a supply-chain guard, and `onlyBuiltDependencies: []` blocks install scripts.
- **Vitest:** no `vitest.config.ts` per package, because the defaults suffice. This is a small deviation from the Phase 0 plan. Add one when a package needs settings.

### D-008 Temporary lint override for hand-off TypeScript
Five hand-off files treat pipe and device-link responses as `any`:
- `apps/mcp-server/src/core-client.ts`
- `apps/mcp-server/src/tools/*.ts` (2 files)
- `services/relay/src/server.ts`
- `services/relay/src/device-link.stub.ts`

Typed lint rejects them (42 errors). The real fix is to validate every core response with Zod, which belongs to Phase 3 (mcp-server) and Phase 7 (relay).

Until then, one labelled block in `eslint.config.js` turns off the affected rules for exactly those files. New files get the full rule set.
- That block also silences `no-unnecessary-type-assertion` on `RELAY_STATE_KEY!`, which hides a real bug: an unset key becomes an empty HMAC key. It is listed in the open items below.
- **Remove the block in Phases 3 and 7.**

### D-009 `pnpm audit` gating
- CI fails on any advisory in production dependencies (`pnpm audit --prod`).
- The full audit runs as a non-blocking report.
- **At Phase 0:** one moderate, dev-only advisory, GHSA-g3hv-75wg-m249 (minimatch ReDoS via eslint 10.14.0). It is fixed in eslint 10.15.0, which is younger than the 7-day release-age guard until 2026-11-20. Take the Dependabot bump after that date rather than weakening the guard.

## Open questions from the kickoff review (need a decision before the phase named)
These are the 25 findings from the kickoff review, in short form. None is fixed yet.

| # | Item | Needed by |
|---|---|---|
| 1 | `Caller::Extension` gets `Gate::Open` for fill/totp/reveal/update in Standard mode, but is identified only by exe path + parent (spoofable). The core must verify the extension pairing on the pipe, or gate it | Phase 2 (policy), Phase 4 |
| 2 | Same-user squatter can pass the HMAC handshake (token readable by the user). Clients must also verify the pipe server process | Phase 2/3 |
| 3 | Peer identity needs a per-machine (admin) install dir; parent PIDs are reusable and spoofable | Phase 2 |
| 4 | AI `Create` is `Gate::Open` in code, but §4/§8 say approval + Hello | Phase 1 (policy) |
| 5 | Strict mode should deny AI reveal; code ignores `strict` for AI | Phase 1 |
| 6 | `get_totp` returns a secret to the model, contradicting §1/§8. Phase unassigned | Phase 3 |
| 7 | Relay device-link methods (`totp.begin/collect`, `approval.cancel`) aren't in the §7 method list or attack test; relay has no auth; `RELAY_STATE_KEY!` can be empty | Phase 7 |
| 8 | Whole-vault-file rollback isn't detected (counter only inside the file); manifest has no `Missing` result | Phase 1 |
| 9 | Approval TTL covers only the click, not hold + Hello; `pending` leaks if the future is dropped; limits aren't per profile | Phase 2 |
| 10 | KDF params have a floor but no ceiling; salt length unchecked | Phase 1 |
| 11 | Clipboard also needs `CanIncludeInClipboardHistory` and `CanUploadToCloudClipboard` | Phase 2 |
| 12 | Server must store only a hash of the auth subkey; fake prelogin params need a server secret | Phase 5 |
| 13 | "Recovery Key" vs "Secret Key / Recovery Kit" undefined; `recovery_vk` alone may bypass the password | Phase 1 |
| 14 | `Secret: Serialize` vs CLAUDE.md rule 3: write down the "only inside `seal`" exception | Phase 1 |
| 15 | AAD names: PLAN `kh/v1/vault/…`, `kh/v1/itemkey/…` vs code `kh/v1/vault-key/…`, `kh/v1/item-key/…`; audit AAD/context not in §5. Proposal: keep the code, fix PLAN (no data exists yet) | Phase 1 |
| 16 | Handshake client-proof byte order (PLAN `kN‖cN`, code `cN‖kN`); `hello.start/finish` missing from the method list | Phase 2 |
| 17 | Pipe name: PLAN uses the user SID, `core-client.ts` uses the username | Phase 3 |
| 18 | Item model drift: `ai_policy` fields, creator values, Android site rules, body padding, `decide` argument order | Phase 1 |
| 19 | CLI console-grant semantics differ between §4 and code; a "console" can't be verified from a pipe peer | Phase 3 |
| 20 | Sync route shape differs; `auth.ts` is a hard-coded stub | Phase 5 |
| 21 | Multi-device manifest model and 409 conflict resolution unspecified | Phase 5 (design in Phase 1) |
| 22 | Which tab `fill_login` targets; behaviour with no extension connected | Phase 3/4 |
| 23 | MCP server connects at startup, defaults the profile to `default`, has no message cap, timeout or parse guard | Phase 3 |
| 24 | Phase 0 "empty build" can only be proven on a Windows runner | Phase 0 (CI) |
| 25 | `tokio` `test-util` in normal deps; PSL refresh cadence; stale path comments in file headers | Phase 1 |

## Phase 1

### D-010 AI `Create` and Strict-mode reveal enforced in `policy::decide`
Resolves kickoff findings #4 and #5:
- `Caller::Ai` with `Action::Create` now returns `Ok(Gate::Presence)` instead of `Ok(Gate::Open)`, matching `PLAN.md` §4 & §8 (`save_login` requires approval + Hello).
- `Caller::Ai` with `Action::Reveal` now returns `Err(Deny::Policy)` when `Settings::strict` is `true`, even if `ai_reveal_enabled` and `item.ai.reveal == Ask::Ask`.
- `policy::tests::no_ai_or_cli_path_reaches_a_secret_without_presence` also asserts AI `Create` never returns `Ok(Gate::Open)`.

### D-011 Argon2id ceiling and 16-byte salt length enforced in `keys.rs`
Resolves kickoff finding #10:
- `derive_master_key` keeps the existing minimum floor (`>= 65_536` KiB, `>= 3` passes, `alg == "argon2id13"`) and adds upper bounds (`<= 1_048_576` KiB / 1 GiB, `<= 20` passes) to block DoS via synced/tampered headers.
- `stretch_and_mix` requires decoded `salt.len() == 16` (`SALT_LEN`).
- `KdfParams::default_new()` generates new vaults with `262_144` KiB (256 MiB), `3` passes, and a random 16-byte base64url salt. `test-vectors/v1.json` is unchanged.

### D-012 Align AAD strings between `aead.rs` and `PLAN.md` §5
Resolves kickoff finding #15:
- Kept the existing `aead::aad` prefixes (`kh/v1/vault-key/{vault}`, `kh/v1/item-key/{vault}/{item}`, `kh/v1/item/{vault}/{item}/{ver}`) and added `recovery_vault_key` (`kh/v1/recovery-vault-key/{vault}`), `device_vault_key` (`kh/v1/device-vault-key/{vault}`), and `sealed_doc` (`kh/v1/doc/{vault}/{name}/{ver}`).
- Updated `docs/PLAN.md` §5 to match `aead.rs` and document `kh/v1/audit` (`KHAUDIT1`).

### D-013 Recovery Key wraps `vault_key` directly; live vs tombstone payload typing
Clarifies kickoff finding #13:
- `Vault::create` generates a 16-byte `secret_key` (mixed with Argon2id(password) via BLAKE2b to derive KEK) and a separate 32-byte `recovery_key` wrapping `vault_key` under `aad::recovery_vault_key(&vault_id)`.
- Soft-deleted items (`deleted = 1`) encrypt a padded `{"deleted":true}` tombstone payload under `aad::item_body` so flipping `deleted` on disk without updating the manifest and ciphertext fails validation on unlock.

### D-014 `Secret` implements `Display` (`[hidden]`) and `ItemPayload` uses power-of-two JSON padding
Resolves kickoff findings #14 and #18:
- `Secret` implements `Display` returning `"[hidden]"` (matching `Debug`). `Secret: Serialize` remains strictly confined to `kh-core` sealing (`encode_padded` / `seal`).
- `item::encode_padded` serializes `ItemPayload` into `Zeroizing<Vec<u8>>` and pads with trailing ASCII spaces (`b' '`) to `len.max(256).next_power_of_two()` before AEAD sealing.

### D-015 Manifest detects missing rows and optional external counter floor
Resolves kickoff finding #8:
- Added `RowCheck::Missing` and `Manifest::verify_all` so deleted SQLite rows (and planted `Unknown` or stale `RolledBack` rows) fail `Vault::unlock`.
- `Vault::unlock` and `Vault::unlock_with_recovery_key` accept `min_manifest_counter: Option<u64>` so hosts/sync clients can store the highest seen manifest counter externally and catch whole-file DB rollback.

### D-016 Dependency hygiene and `url 2.5.9` security update
Resolves kickoff finding #25 and current `cargo-deny` advisories:
- Moved `tokio` `"test-util"` feature to `[dev-dependencies]` in `crates/kh-core/Cargo.toml` and added pinned `proptest = "1.12.0"` and `tempfile = "3.27.0"`.
- Bumped `url` (`2.5.8 -> 2.5.9`) for `RUSTSEC-2026-0592` (`Url::origin()` stack overflow on nested `blob:` URLs) and updated `pin-project-lite` (`0.2.17 -> 0.2.19`, un-yanked).
- Added `crates/kh-core/fuzz` (excluded from workspace, `corpus/` and `artifacts/` gitignored) and ran the 10-minute `cargo-fuzz` check in WSL2 Ubuntu `aarch64-unknown-linux-gnu` since `cargo-fuzz` on Windows requires x86-64 MSVC.

## Phase 2

### D-017 Handshake `clientProof` byte order and pre-auth framing
Resolves kickoff finding #16:
- Aligned `docs/PLAN.md` §7 with both `kh_core::handshake::client_proof_ok` and `apps/mcp-server/src/core-client.ts`: `clientProof = HMAC(token, "kh/v1/client" ‖ cN ‖ kN)`.
- Exported `kh_core::handshake::client_proof` so `kh-ipc` reuses the exact core HMAC implementation without duplicating crypto logic.
- Documented `hello.start` / `hello.finish` explicitly as pre-auth handshake framing, separate from the 8 post-auth `ALLOWED_METHODS`.

### D-018 Approval broker hardening (`approvals.rs`)
Resolves kickoff finding #9:
- `ApprovalRequest` now carries `profile: String` and `ApprovalBroker` rate-limits `per_window` per profile while keeping `max_pending` global.
- A RAII `PendingGuard` decrements `pending` on drop so cancelled/timed-out futures never leak pending slots.
- A single `timeout(limits.ttl, ...)` wraps both `ui.ask` and `presence.verify` (45s covers hold + Hello).
- Added `block_ai_for(duration)` / `is_ai_blocked()` for `"Block AI for 10 minutes"`.

### D-019 Windows pipe DACL, excluded clipboard, and `serde_json 1.0.157`
Resolves kickoff finding #11 and current RustSec advisories:
- `kh_win::pipe::create_user_only_pipe` creates `\\.\pipe\keyhaven-{SID}` with `first_pipe_instance` + `reject_remote_clients(true)` and an explicit SDDL DACL `D:P(A;;GA;;;{SID})`, keeping `unsafe` isolated inside `kh-win` (`kh-ipc` and `keyhaven_desktop` stay `unsafe_code = "deny"`).
- `kh_win::clipboard::copy_secret_excluded` sets `ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory = 0`, and `CanUploadToCloudClipboard = 0`, paired with a 30s `clear_if_matches` timer.
- Bumped `serde_json` (`1.0.154 -> 1.0.157`) for `RUSTSEC-2026-0650` / `RUSTSEC-2026-0659` (`cargo deny check` clean).

### D-020 `apps/desktop` builds frontend via workspace `typescript` + `withGlobalTauri`
- Rather than adding bundler/npm dependencies with install scripts (blocked by `pnpm-workspace.yaml` `onlyBuiltDependencies: []`), `apps/desktop` compiles native ES modules directly via workspace `typescript 6.0.3` (`scripts/build.mjs` -> `dist/`) and uses Tauri 2's `"withGlobalTauri": true`.
- `TauriPrompt` emits `approval:requested` and can only be settled via the in-process `approval_resolve` Tauri command after the UI's 1-second `HoldGate`; `IpcServer` can never settle approvals.
- Updated `.github/workflows/ci.yml` to install Tauri 2 Linux WebKit/GTK prerequisites on `ubuntu-latest`.

### D-021 `CoreRuntime` lock discipline across async approvals
- `CoreRuntime` uses `std::sync::Mutex` around `Vault`, `AppSettings`, and `ProfileStore` and never holds the mutex across `.await` of `ApprovalBroker::request`, preventing deadlocks or stale approvals while the user holds & verifies Windows Hello (and re-checking vault lock state after approval).

## Phase 3

### D-022 `get_totp` deferred from AI MCP surface / no secrets returned to model
- `apps/mcp-server` exposes the 5 Phase 3 tools from `docs/PLAN.md` §8 (`search_items`, `fill_login`, `generate_password`, `save_login`, `update_item`) with strict Zod schemas (`z.object(...).strict()`).
- `get_totp` stays off the MCP tool surface until a browser fill target exists for 2FA codes in Phase 4 (`totp.request` in `kh-ipc` returns `{ status }` without secret material). `search_items` returns metadata only (`id`, `title`, `kind`, `username`, `site`, `tags`, `favorite`, `updatedAt`, stripped of control characters and capped at 80 chars for titles) and checks vault lock status before resolving caller policy so locked vaults return `{ locked: true, items: [] }`.

### D-023 `KEYHAVEN_PROFILE`-required lazy MCP client and Windows SID pipe resolution
- `apps/mcp-server/src/index.ts` requires `KEYHAVEN_PROFILE` at startup and fails cleanly if missing, rather than silently defaulting or mutating pairing state.
- `LazyCoreClient` resolves `KEYHAVEN_PIPE` (or `\\.\pipe\keyhaven-<SID>` on Windows via `whoami /user /fo csv /nh`, `/tmp/keyhaven.sock` or `$XDG_RUNTIME_DIR/keyhaven.sock` on POSIX), completes mutual HMAC-SHA256 `hello.start`/`hello.finish`, enforces 64 KiB frame limits and 55s timeouts, and cleans up stale ESLint Phase-0 overrides in `eslint.config.js`.

### D-024 `kh-cli` thin-client boundary and `profile` write exclusion
- `crates/kh-cli` (`kh`) is a stateless thin pipe client supporting `status`, `search`, `get`, and `generate`; secret reads (`kh get`) invoke `reveal.request` (requiring `ApprovalBroker` + Windows Hello presence) and zeroize returned secrets (`Zeroizing<String>`).
- `kh profile <list|add|remove>` refuses to execute over IPC and directs the user to the desktop UI so profile creation/editing never crosses the named pipe.

## Phase 4

### D-025 Single-use extension pairing challenge and session token (`kh-ipc` / desktop)
Resolves kickoff finding #1:
- Because a same-user process could otherwise claim the extension profile if it obtained the executable+parent trust path alone, `apps/desktop` generates a short-lived one-time `XXXX-XXXX` pairing challenge (`{profile}.pair` storing `SHA-256` hash + expiry, mode `0600`) via owner-only `extension_begin_pairing` without adding any new pipe methods (`ALLOWED_METHODS` stays the exact 8 methods).
- `kh-native-host` verifies and consumes the pairing code once (`verify_and_consume_pairing_code`), mints a 32-byte extension session token stored hashed in `{profile}.ext-paired`, and authenticates extension requests against it.

### D-026 Tab-bound browser fill via origin-gated `reveal.request` and top-frame isolation
Resolves kickoff finding #22:
- `RevealRequestParams` adds optional `tabOrigin` and `RevealRequestResult` adds optional `username` for `Caller::Extension`. `CoreRuntime::pipe_reveal` requires a matching `site_matches(rule, tab_origin)` rule before and after policy/Hello gating, returning `no_matching_tab` on mismatch (including look-alike domains, `alice.github.io` vs `mallory.github.io`, IP/port mismatches, or HTTP downgrades).
- The MV3 extension (`apps/extension`) sets `content_scripts[0].all_frames = false`, dispatches `KEYHAVEN_FILL` exclusively to `{ tabId, frameId: 0 }`, re-verifies the authoritative `chrome.tabs.get(tabId)` origin after Native Messaging returns to defeat navigation races, and keeps `save_login` pending prompts in service-worker memory only.

### D-027 Zero-runtime-dependency MV3 extension build and E2E test harness
- Matching `apps/desktop` under `pnpm-workspace.yaml` `onlyBuiltDependencies: []` (D-007), `apps/extension` compiles pure strict TypeScript to `dist/` via `tsc` (`scripts/build.mjs`) with zero external runtime dependencies or install scripts (`pnpm audit --prod` clean).
- `crates/kh-native-host/tests/native_host_e2e.rs` tests Native Messaging framing + full IPC/CoreRuntime PSL/look-alike/IP/Strict-mode flows; `apps/extension/test/extension.e2e.test.ts` tests controller/content-guard boundaries and built MV3 manifest invariants under Vitest, alongside an optional unpacked-Chromium runner in `apps/extension/e2e/playwright-runner.mjs`.

## Phase 5

### D-028 `scrypt` verifier hashing and deterministic fake prelogin secret (`services/sync-server`)
Resolves kickoff finding #12:
- `services/sync-server` never stores `authVerifier`, `recoveryVerifier`, or raw bearer `accessToken`s: verifiers are hashed with per-account random 16-byte salts via `node:crypto` `scryptSync` and checked with `timingSafeEqual`; sessions store only `SHA-256(token)`.
- `POST /v1/prelogin` returns deterministic fake Argon2id parameters (`HMAC-SHA256(serverSecret, "kh/v1/fake-prelogin/" || email)[0..16]`) for unknown emails (`serverSecret >= 32` bytes), preventing email enumeration.

### D-029 Zero-knowledge sync API, device approval, and domain-separated recovery login
Resolves kickoff finding #20:
- Added `POST /v1/accounts`, `POST /v1/prelogin`, `POST /v1/login`, `POST /v1/devices` (pending device + 8-char SHA-256 hashed approval code with 5-minute TTL), `POST /v1/devices/:deviceId/approve` (requires existing approved device session), `POST /v1/login/recovery`, and `GET /v1/vaults/:vaultId/items?since=` alongside `PUT /v1/vaults/:vaultId/items/:itemId`.
- Added `kh_core::keys::derive_recovery_auth_verifier` (`BLAKE2b-256("kh/v1/recovery-auth/" || recovery_key)`) so the raw Recovery Key never leaves the client during recovery sign-in.

### D-030 Trait-based core sync (`kh-core::sync`) and `seq` preservation across local edits
Resolves kickoff finding #21:
- `Vault::update_item` and `Vault::delete_item` preserve `existing.seq` (`If-Match` cursor of the last server revision seen locally) while bumping `ver`, preventing spurious self-conflicts on synced updates.
- `kh_core::sync::sync_vault` runs pull-then-push behind `SyncTransport`, stores `{ cursor, synced_ver }` inside sealed doc `"sync_state"`, verifies AEAD ciphertext + `aad::item_key`/`aad::item_body` + rollback bounds before SQLite mutation, and resolves 409/dirty conflicts by preserving the local edit as `"{title} (Conflict copy)"` and accepting the server's authoritative row.

## Phase 6

### D-031 Android app, DAL, and browser compatibility matching lives in `kh-ffi` (`crates/kh-ffi`)
- `crates/kh-ffi` wires UniFFI 0.32.2 directly to `kh_core::vault::Vault` (`Vault::open`, `create_vault`, password/recovery/device-Keystore unlock, search, login creation, password generator, and `match_for_autofill`) with `[lints] workspace = true` (`unsafe_code = "deny"`).
- Native Android app package + constant-time SHA-256 signing-certificate matching, Digital Asset Links (`assetlinks.json` `delegate_permission/common.get_login_creds` / `common.handle_all_urls`) verification, and allowlisted browser `site_matches` gating execute inside `kh-ffi` (`android_match.rs`) so wrong-signature impersonators and unlisted browsers fail closed in the shared Rust core.

### D-032 Android Gradle/instrumented verification boundary on this host
- `apps/android` implements Keystore `AES-256-GCM` biometric key binding (`KeystoreDeviceKey.kt`), `AppIdentityVerifier.kt` (`SigningInfo` SHA-256 extraction + `MessageDigest.isEqual`), `KeyhavenAutofillService.kt`, `KeyhavenCredentialProviderService.kt`, `PushApprovalHandler.kt`, adaptive Galaxy Z Fold 7 Compose layouts (`FoldableLayout.kt` via Jetpack `WindowInfoTracker`), JVM unit tests (`AppIdentityVerifierTest.kt`), and AndroidX instrumented tests (`AutofillSecurityInstrumentedTest.kt`).
- Because JDK, Gradle, and the Android SDK/emulator are not installed on this Windows ARM64 / WSL2 build host, full Rust `kh_ffi` integration tests (`android_autofill_ffi.rs`) verify all Chrome, PSL, look-alike, two-allowlisted-apps, DAL, and wrong-signature-refusal rules on-host, while APK assembly and Android instrumented execution run once JDK + Android SDK / CI Android runner are present.

## Phase 7

### D-033 Remote relay (`services/relay`) OAuth introspection, MRTR elicitation, and key isolation
Resolves kickoff finding #7:
- `services/relay` exposes a remote MCP Streamable HTTP endpoint (`@modelcontextprotocol/server` 2.4.0 / `@modelcontextprotocol/node` 2.1.2) protected by external RFC 7662 OAuth token introspection (`oauth.ts`), RFC 9728 protected-resource metadata (`/.well-known/oauth-protected-resource/mcp`), and RFC 8414 authorization-server metadata (`/.well-known/oauth-authorization-server`) without ever issuing tokens or storing vault keys/plaintext items.
- Multi-round-trip `get_totp` requires client `elicitation` capability before forwarding to the user's desktop, dispatches non-secret push approval alerts (`push.ts` via FCM HTTP v1 / APNs / noop), seals `requestState` with `RELAY_STATE_KEY` (`>= 32` bytes validated at startup), and routes approval cancellation (`approval.cancel`) and collection (`totp.collect`) cleanly over the device link.

### D-034 Outbound WebSocket device link and full removal of D-008 ESLint overrides
- `WebSocketDeviceLinkHub` (`services/relay/src/device-link.ts`) replaces `device-link.stub.ts` with an RFC 6455 WebSocket hub initiated outbound by the user's desktop core (`Authorization: Bearer <secret>` + `X-Keyhaven-Account` headers on upgrade, or first-frame `{ type: 'auth', accountId, secret }` validated in constant time with `timingSafeEqual`), capping frames at 64 KiB and returning `{ status: 'device_offline' }` whenever the desktop is disconnected.
- Removed the last remaining `device-link.stub.ts` rule relaxation from `eslint.config.js` so zero D-008 ESLint overrides remain anywhere in the workspace.

## Phase 8

### D-035 Authenticode verification, per-machine installer, CycloneDX SBOM, and post-lock memory scan
- `crates/kh-win/src/peer.rs` adds `verify_authenticode` via Win32 `WinVerifyTrust` (`WINTRUST_ACTION_GENERIC_VERIFY_V2`, `WTD_UI_NONE`, `WTD_REVOKE_NONE`, `WTD_CACHE_ONLY_URL_RETRIEVAL`), and `PeerAllowlist::default_windows_install()` (`crates/kh-ipc/src/peer.rs`) requires Authenticode + protected `Program Files` paths (excluding generic `node.exe` so arbitrary scripts cannot claim AI access).
- `apps/desktop/src-tauri/tauri.conf.json` configures per-machine NSIS (`installMode: "perMachine"`) + WiX `.msi` installers targeting `C:\Program Files\Keyhaven`.
- Added `scripts/generate-sbom.mjs` (CycloneDX 1.5 JSON combining locked Cargo and production pnpm dependencies), automated Linux heap scan `crates/kh-core/tests/memory_zeroize.rs`, Windows dump scanner `scripts/scan-memory-after-lock.ps1`, and full checklist `docs/RELEASE.md`.

### D-036 Fresh-eyes adversarial security review remediations (`465dfb08` & `bbbbd059`)
- Hardened core, IPC, Android, Extension, Sync Server, and Relay paths after two independent adversarial security audits (`bbbbd059` run on `Model: "inherit"`):
  - **Core & Desktop:** Enforced `Caller::Extension` presence gate in Strict mode (`policy.rs`), bound `at` timestamp into `AuditLog::link` MAC (`audit.rs`), stopped sync `apply_synced_item` rollback/tombstone resurrection (`vault.rs`, `sync.rs`), added `ApprovalBroker::request_owner_presence` so `"Block AI for 10 min"` never blocks owner Strict-mode copies (`approvals.rs`, `runtime.rs`), enforced post-approval `resolve_caller`/`decide` TOCTOU re-checks and idle lock checks (`runtime.rs`), persisted external manifest counter watermarks in desktop state (`apps/desktop/src-tauri/src/lib.rs`), and wrapped clipboard/Hello buffers in `Zeroizing` (`clipboard.rs`, `hello.rs`).
  - **Named Pipes & Native Host:** Restricted extension peer check to immediate parent (`ancestors.first()`), stopped `parent_chain` on exited PIDs, pre-allocated & recycled all `16` Windows pipe slots (`create_user_only_pipe_with_max` + `IpcServer` pool), verified pipe server EXE/Authenticode via `GetNamedPipeServerProcessId` (`kh-ipc/src/client.rs`), surfaced `IpcServer::bind` errors loudly, and HMAC-bound `{profile}.ext-paired` (`profiles.rs`).
  - **Android, Extension & Services:** Pinned official release SHA-256 certs for all 5 browsers (`android_match.rs`, `AppIdentityVerifier.kt`), checked active `apkContentsSigners`, enforced HTTPS `webScheme` + single-domain autofill context (`KeyhavenAutofillService.kt`), required continuous hold + `BiometricPrompt` in `PushApprovalActivity`, moved extension `sessionToken` to RAM-only `chrome.storage.session` with `sender.tab` isolation and non-HTTP save wipes, added 256 KiB cap / bucket eviction / strict `If-Match` / IP-scoped rate limiting / duplicate-vault `409` in `services/sync-server`, and added HMAC per-account `deriveDeviceLinkToken`, OAuth `aud` & per-tool scope validation, and `WaitState.accountId` binding in `services/relay`.

### D-037 Documented Windows Standard-mode operational boundary (`README.md`)
- Aligned `README.md` Threat Model with `docs/PLAN.md` §4, explicitly documenting what Keyhaven cannot stop — including native Windows unsandboxed agents (`PLAN.md` §2/#15) and same-user `PROCESS_CREATE_PROCESS` PPID spoofing against a running browser in Standard mode (mitigated by enabling **Strict mode**, which requires Windows Hello on every extension fill and write).

### D-038 Placeholder desktop icons (`apps/desktop/src-tauri/icons/`)
- `apps/desktop/src-tauri/icons/icon.png` (104-byte 32×32 solid green PNG) and the generated multi-size `apps/desktop/src-tauri/icons/icon.ico` (16, 32, 48, and 256 px derived from `icon.png`, referenced in `apps/desktop/src-tauri/tauri.conf.json`) are temporary placeholders created to unblock Windows `tauri-build` resource compilation.
- Real production artwork (and any platform icon sizes required for final branding) must replace these placeholders before any public release.

### D-039 Geometric Keyhaven shield/keyhole icon set (supersedes D-038)
- Replaced the 104-byte green placeholder icons with a clean, anti-aliased dark-slate shield + emerald border + keyhole emblem across `apps/desktop/src-tauri/icons/`:
  - `32x32.png` (32×32), `128x128.png` (128×128), `128x128@2x.png` (256×256), `icon.png` (512×512), and multi-size `icon.ico` (16, 32, 48, 64, 128, and 256 px).
- Updated `apps/desktop/src-tauri/tauri.conf.json` `bundle.icon` to include all five icon assets. Custom final artwork can still swap in before public release if desired.

### D-040 Unsigned / personal-use SHA-256 binary pinning default for Windows peer checks
- **Why:** Purchasing an EV/OV Authenticode code-signing certificate is deferred until public release; Juel is the sole user on this machine, and Dev Lead selected SHA-256 install/first-run binary pinning as the default personal-use mode until a certificate is bought.
- **Mechanism (`crates/kh-ipc/src/peer.rs`, `client.rs`, `apps/desktop/src-tauri/src/lib.rs`):**
  - Added `BinaryTrustMode` (`SignedOnly` vs `SignedOrPinnedSha256`) and `BinaryPinStore` (`version: 1`, canonicalized path -> 64-char hex SHA-256, verified with `subtle::ConstantTimeEq`).
  - `PeerAllowlist::default_windows_install()` stays strict `SignedOnly`. `PeerAllowlist::default_windows_personal_or_signed(pins)` (used by the desktop app) enforces the exact same `C:\Program Files\Keyhaven\` protected paths and browser ancestor checks, accepts valid Authenticode signatures **unchanged**, and when unsigned falls back to constant-time SHA-256 verification against `%LOCALAPPDATA%\Keyhaven\binary-pins.json`.
  - Pins are recorded at install time or first run (`record_if_missing` never silently overwrites an existing pin), and missing pins or SHA-256 mismatches fail closed.
  - `IpcClient::connect` similarly preserves the signed Authenticode server check and falls back to `BinaryPinStore` verification when unsigned, only for `C:\Program Files\Keyhaven\Keyhaven.exe` (and `same_process_test`).
- **Scope limit:** Because `%LOCALAPPDATA%\Keyhaven` is user-writable, this protects against binary replacement on disk by external scripts/updates and unsigned pipe impostors rather than same-user admin-level modification of user appdata; switching back to strict Authenticode-only for public distribution keeps `PeerAllowlist::default_windows_install()` ready once signed binaries ship.

### D-041 Packaging `@keyhaven/mcp-server` as `keyhaven-mcp.exe` via Node 25 SEA (`scripts/build-mcp-sea.mjs`)
- Wrapped top-level await in `apps/mcp-server/src/index.ts` inside an `async function main()` entry point (preserving ESM execution via `dist/index.js` while enabling CJS bundling).
- Added `scripts/build-mcp-sea.mjs`, which bundles `apps/mcp-server/src/index.ts` (`@modelcontextprotocol/server` 2.4.0, `zod` 4.6.7) via `esbuild --platform=node --format=cjs --target=node24` and invokes Node 25 (`v25.5.0` ARM64)'s built-in `--build-sea` to produce `target/release/keyhaven-mcp.exe`.
- Staged `binaries/keyhaven-mcp` as an `externalBin` sidecar in `apps/desktop/src-tauri/tauri.windows.bundle.json` and `scripts/build-windows-installer.ps1` alongside `kh.exe` and `kh-native-host.exe`.

### D-042 Android `libkh_ffi.so` Gradle build + `VaultBridge` wiring, Windows `\\?\` normalization, and Chromium `System32\cmd.exe` trampoline
- **Android (`apps/android`):** Added `buildRustFfi` in `apps/android/app/build.gradle.kts` (`cargo ndk -t arm64-v8a -t x86_64 build --release --locked -p kh_ffi` with NDK `27.2.12479018`), generated matching `uniffi 0.32.2` Kotlin bindings (`uniffi/kh_ffi/kh_ffi.kt`), and wired `VaultBridge.kt` (`UniFfiVaultAdapter` / `NativePreOpenAdapter`) so the refuse-everything fallback (`InMemoryDemoAdapter`) runs only when `libkh_ffi.so` is absent. Added `.gitignore` exclusions for generated Android Gradle/build/`jniLibs` directories while keeping `gradlew`, `gradlew.bat`, and `gradle/wrapper/*` tracked.
- **Windows Path & Native Messaging Verification (`kh-ipc`, `kh-native-host`, `apps/desktop`):**
  - Added `kh_ipc::peer::strip_windows_verbatim_prefix` to normalize `\\?\` paths returned by Windows `std::fs::canonicalize()` across `BinaryPinStore::normalize_path`, `matches_any_exe`, `IpcClient::connect`, and `verify_browser_parent`.
  - Branded Chromium/Edge on Windows launches Native Messaging hosts via `C:\Windows\System32\cmd.exe /c` (where `cmd.exe` uses Windows catalog signatures so `WinVerifyTrust` returns `false`, placing signed `msedge.exe`/`chrome.exe` at `ancestors[1]`). `verify_browser_parent` and `PeerAllowlist::is_allowed(ProfileKind::Extension, ...)` now unwrap **only** `%SystemRoot%\System32\cmd.exe` when checking the signed browser grandparent, continuing to refuse untrusted `cmd.exe` parents or spoofed intermediate launchers (`evil-launcher.exe`).
  - Added isolated environment overrides (`KEYHAVEN_DATA_DIR`, `KEYHAVEN_CLIENTS_DIR`, `KEYHAVEN_PIPE`, and `KEYHAVEN_INSTALL_DIR` in pinned personal mode) so `target\release\Keyhaven.exe` can be tested against temporary Edge profiles without installing into `Program Files` or touching real user data.

### D-043 CI: build the desktop frontend before Rust checks; pin `hono` with a pnpm override
- `tauri::generate_context!()` reads `apps/desktop/dist` at compile time and `dist/` is gitignored, so the Rust CI jobs now build the desktop frontend first.
- `pnpm-workspace.yaml` overrides every `hono` copy to 4.13.26 (GHSA-fchq-xxfc-3c5m), because `@modelcontextprotocol/node` also pulls it in. Drop the override once that package requires a fixed version itself.
