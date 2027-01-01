# Keyhaven External Security Review Brief

**Status:** Internal implementation + internal fresh-eyes adversarial audit (`bbbbd059`, `Model: "inherit"`) complete; external security review open (`docs/PLAN.md` §13 Phase 8).
**Working Name:** `Keyhaven` (subject to pre-release rename/license selection per `docs/PLAN.md` §15 and `docs/DECISIONS.md` D-006).

---

## 1. Review Scope & Repository Layout

Keyhaven is a local-first password manager for Windows 11, Chrome/Edge, and Android with an AI-safe MCP connector. The non-negotiable invariant is that **only `crates/kh-core` holds master/vault/item keys**, and **user presence (Windows Hello / Android BiometricPrompt + explicit confirmation) gates every secret access or mutation**.

### High-Priority Audit Surface

| Component | Path | Security Role |
|---|---|---|
| Core Crypto & Vault | [`crates/kh-core/`](../crates/kh-core/) | Argon2id + BLAKE2b KDF (`256 MiB`, `3` passes default; min `64 MiB`/`3`, max `1 GiB`/`20`), XChaCha20-Poly1305 AEAD + strict AAD domains, SQLite store, encrypted rollback-proof manifest (`counter`), keyed audit MAC chain (`KHAUDIT1`), PSL domain matching (`psl`), `policy::decide`, `ApprovalBroker`, `sync_vault` |
| Crypto Test Vectors | [`crates/kh-core/test-vectors/v1.json`](../crates/kh-core/test-vectors/v1.json) | Immutable cross-language libsodium vectors (MUST NOT change) |
| Windows Security Primitives | [`crates/kh-win/`](../crates/kh-win/) | **Only crate allowed `unsafe`** (`#![cfg(windows)]`; every block requires `// SAFETY:`): Windows Hello (`UserConsentVerifierInterop`), `S-1-5-32-544`/`S-1-5-18` user-only named-pipe DACLs, excluded clipboard + 30s wipe, Toolhelp process/parent verification, `WinVerifyTrust` Authenticode |
| Local IPC Server & Peer Checks | [`crates/kh-ipc/`](../crates/kh-ipc/) | Pre-auth mutual HMAC handshake (`hello.start`/`hello.finish`), strict 8-method post-auth `ALLOWED_METHODS`, 64 KiB frame cap, `CoreRuntime` lock discipline, `PeerAllowlist`, `BinaryPinStore` (`D-040`) |
| Desktop Host & UI | [`apps/desktop/`](../apps/desktop/) | Tauri 2 host (`CoreRuntime`, `TauriPrompt` + 1s `HoldGate`, idle lock, watermark persistence, per-machine `C:\Program Files\Keyhaven` installer) |
| Native Messaging Host & Extension | [`crates/kh-native-host/`](../crates/kh-native-host/), [`apps/extension/`](../apps/extension/) | Browser parent verification (`verify_browser_parent`), single-use `XXXX-XXXX` pairing challenge, MV3 `all_frames: false` top-frame fill + post-IPC origin re-check, RAM-only `chrome.storage.session` token |
| Thin CLI & Local MCP Server | [`crates/kh-cli/`](../crates/kh-cli/), [`apps/mcp-server/`](../apps/mcp-server/) | Stateless pipe clients; strict Zod schemas; `search_items` metadata-only & locked-vault safe; canary prompt-injection isolation (`get_totp` omitted locally) |
| Android & UniFFI | [`crates/kh-ffi/`](../crates/kh-ffi/), [`apps/android/`](../apps/android/) | `unsafe_code = "deny"` UniFFI bridge, signing-cert SHA-256 + Digital Asset Links (`assetlinks.json`), Keystore `AES-256-GCM` + `BiometricPrompt`, `AutofillService`, `CredentialProviderService`, continuous-hold push approvals |
| Zero-Knowledge Sync & Remote Relay | [`services/sync-server/`](../services/sync-server/), [`services/relay/`](../services/relay/) | `scrypt` hashed verifiers, HMAC fake prelogin, 409 `seq`/`ver` rollback enforcement; external RFC 7662 OAuth introspection, `elicitation` capability gate, sealed MRTR `WaitState`, outbound RFC 6455 device link |

Workspace compiler lints in [`Cargo.toml`](../Cargo.toml):
- `unsafe_code = "deny"` globally (`crates/kh-win` overrides locally)
- `clippy::undocumented_unsafe_blocks = "deny"`

---

## 2. Threat Model (`docs/PLAN.md` §4 & `README.md`)

### Protects Against
1. **Disk & sync server compromise:** Secrets are wrapped per-item with random item keys and XChaCha20-Poly1305 under versioned AAD (`kh/v1/item/{vault}/{item}/{ver}`). Sync server holds ciphertext blobs and `scrypt`-salted verifiers only.
2. **Database rollback & audit truncation:** SQLite rows (including padded tombstones `{"deleted":true}`) are authenticated by an encrypted monotonic `manifest` (`counter`) and external watermark `min_manifest_counter`. Audit log entries form a keyed BLAKE2b MAC chain anchored in the manifest.
3. **Hijacked / prompt-injected AI agents:** Items default to `ai.visible = false`. AI tools never receive vault keys, and `fill_login` dispatches passwords directly to the browser without returning secret material to the LLM. Every fill/reveal/write/update gates through `policy::decide` + UI `ApprovalBroker` + Windows Hello.
4. **Same-user pipe squatters & unauthorized peers:** Pipes bind exclusively to the signed-in user SID (`D:P(A;;GA;;;{SID})`) with `first_pipe_instance` and pre-allocated/recycled 16-slot pools, verify server PID via `GetNamedPipeServerProcessId` and client PID/ancestors, and complete mutual HMAC-SHA256 challenge-response without transmitting the token. No `unlock`, `approve`, `export`, `settings.set`, or `delete` RPC exists on the pipe.
5. **Phishing look-alikes & cross-origin frames:** Origin matching uses Mozilla's Public Suffix List (`psl`), blocks look-alike subdomains (`alice.github.io` vs `mallory.github.io`), checks `tabOrigin` before and after approval, and forces MV3 `all_frames: false` / top-frame fills.
6. **Clipboard & post-lock residue:** Desktop clipboard sets monitor/history/cloud exclusions and clears after 30s; sensitive buffers use `zeroize::Zeroizing`.

### Documented Operational Boundaries (Cannot Stop)
- **Same-user malware with injection or PPID-spoofing rights while unlocked:** In Standard mode (`Caller::Extension` fill = `Gate::Open`), a same-user process with `PROCESS_CREATE_PROCESS` on a running browser or `PROCESS_VM_READ` against the process can abuse the unlocked session. Enabling **Strict mode** requires Windows Hello on every extension fill and write.
- **User-approved social engineering:** Explicitly confirming an approval modal + Windows Hello grants the approved action.
- **Compromised OS / Windows Hello / browser / Keystore.**
- **Unsandboxed native Windows agents:** Run AI agent sessions inside WSL2 or treat native Windows agents as untrusted processes constrained to explicit pairing profile scopes (`CLAUDE.md`, `PLAN.md` §2/#15).
- **Unavailable Windows Hello / TPM:** Non-Windows stubs fail closed (`false` for presence); missing TPM falls back to master password gating or refusal.

---

## 3. Architecture & Key Security Decisions

- **Crypto & Encoding:** Argon2id (`alg = "argon2id13"`) mixed with a 16-byte `secret_key` via BLAKE2b derives the KEK; separate 32-byte `recovery_key` wraps `vault_key` (`D-013`). `ItemPayload` is JSON-serialized into `Zeroizing<Vec<u8>>` and space-padded to power-of-two `>= 256` bytes (`D-014`).
- **Pre-Auth vs 8 Post-Auth Pipe Methods (`D-017`):** `hello.start` / `hello.finish` complete mutual HMAC (`"kh/v1/core"` / `"kh/v1/client" ‖ cN ‖ kN`). Post-auth methods are strictly `{items.search, fill.request, item.create, item.update, reveal.request, totp.request, generate, status}` — check `ALLOWED_METHODS` in [`crates/kh-ipc/src/protocol.rs`](../crates/kh-ipc/src/protocol.rs).
- **Single-Use Browser Pairing (`D-025`, `D-026`):** `extension_begin_pairing` creates an `XXXX-XXXX` code hashed (`SHA-256`) in `{profile}.pair`; `kh-native-host` verifies + deletes it in constant time, issues a 32-byte session token (HMAC-bound on disk, RAM-only `chrome.storage.session` in the browser), and requires `msedge.exe`/`chrome.exe` immediate parent verification.
- **Remote Relay (`D-033`, `D-034`):** Stateless relay enforces external RFC 7662 token introspection + `aud`/scope checks, refuses `get_totp` if client lacks `elicitation` capability, dispatches push alerts without secret payloads, seals `WaitState` with `RELAY_STATE_KEY` (`>= 32` bytes), and returns `device_offline` if the outbound desktop WebSocket is disconnected.

---

## 4. Unsigned / Personal-Use Mode (`D-040`) — Special Review Focus

Until Juel purchases an Authenticode code-signing certificate for public distribution, Dev Lead selected **SHA-256 binary pinning** as the default personal-use verification mode (with Juel as the sole local user):

- **Implementation:** [`BinaryTrustMode`](../crates/kh-ipc/src/peer.rs) (`SignedOnly` default vs `SignedOrPinnedSha256`) and [`BinaryPinStore`](../crates/kh-ipc/src/peer.rs), consumed in [`PeerAllowlist::default_windows_personal_or_signed`](../crates/kh-ipc/src/peer.rs), [`IpcClient::connect`](../crates/kh-ipc/src/client.rs), and [`apps/desktop/src-tauri/src/lib.rs`](../apps/desktop/src-tauri/src/lib.rs).
- **Behavior:**
  1. `PeerAllowlist::default_windows_install()` remains strictly `SignedOnly` (`WinVerifyTrust` required).
  2. When `BinaryTrustMode::SignedOrPinnedSha256` is active:
     - **Valid Authenticode signature -> allowed immediately (signed path unchanged).**
     - **Unsigned binary -> constant-time (`subtle::ConstantTimeEq`) SHA-256 file check** against `%LOCALAPPDATA%\Keyhaven\binary-pins.json` (`KEYHAVEN_BINARY_PINS` override for tests). Missing pin or hash mismatch fails closed.
     - Protected `C:\Program Files\Keyhaven\` path restrictions and browser Authenticode checks remain enforced.
     - `record_install_dirs` / `record_if_missing` records missing pins on install/first run and **never silently overwrites an existing pin**.
- **Reviewer focus:** Because `%LOCALAPPDATA%\Keyhaven\binary-pins.json` lives in user-writable storage, unsigned mode prevents unsigned impostors/tampered binaries elsewhere or post-pin file replacement, but a same-user process with `%LOCALAPPDATA%` write access before first run or modifying the pin file is within the same-user trust boundary. Switching `lib.rs` back to `PeerAllowlist::default_windows_install()` restores strict `WinVerifyTrust`-only enforcement once signed PE binaries ship.

---

## 5. How to Build and Test

### Windows 11 (`rust-toolchain.toml` pinned `1.97.0`)
```powershell
# Rust checks & targeted pinning/IPC security tests
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked

# Per-machine Windows installer (produces Keyhaven.exe, kh.exe, kh-native-host.exe, NSIS + MSI)
powershell -ExecutionPolicy Bypass -File scripts/build-windows-installer.ps1

# Windows attack & memory scripts (run manually with Keyhaven.exe unlocked/locked)
.\tests\attack\same-user-attack.ps1
.\scripts\scan-memory-after-lock.ps1 -Canary "<TEST_CANARY>"

# CycloneDX 1.5 SBOM
node scripts/generate-sbom.mjs --out dist/keyhaven-sbom.cdx.json
```

### Android (`apps/android`, JDK 17 + Android SDK API 35)
```powershell
cd apps\android
.\gradlew.bat testDebugUnitTest assembleDebug
# APK output: apps\android\app\build\outputs\apk\debug\app-debug.apk
```

### Linux / WSL2
```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p kh_win --target x86_64-pc-windows-msvc --all-targets -- -D warnings
cargo test --workspace
cargo deny check
pnpm --filter @keyhaven/desktop build && pnpm --filter @keyhaven/extension build
pnpm -r lint && pnpm -r typecheck && pnpm -r test && pnpm audit --prod
```

---

## 6. Known Open Items & Prior Internal Audit

- **Prior Internal Audit (`bbbbd059`, `D-036`):** Remediated strict-mode extension presence gate, audit timestamp MAC binding, sync rollback/tombstone resurrection, owner Strict-mode copy bypass around `"Block AI"`, post-approval TOCTOU & idle checks, 16-slot pipe pre-allocation, `GetNamedPipeServerProcessId` server check, Chrome/Edge/Firefox/Brave/Samsung pinned Android certs, continuous-hold push confirmation, RAM-only extension session tokens, and relay `aud`/scope/`WaitState` binding.
- **Known Open Gaps Before Public 1.0 Release:**
  1. Code-signing certificate purchase & Authenticode signing of shipped binaries/installers (`D-040` interim pinning in use).
  2. `keyhaven-mcp.exe` is not yet packaged as a standalone signed Windows PE binary (`apps/mcp-server` is a Node ESM package; recommended fix is a thin native Rust `crates/kh-mcp` stdio bridge or Node SEA).
  3. `libkh_ffi.so` JNI shared library is not yet compiled into `apps/android/app/src/main/jniLibs/` (`aarch64-linux-android` rustup target / `cargo-ndk` needed; `VaultBridge` runs fail-closed `InMemoryDemoAdapter` meanwhile).
  4. Manual/hardware verification open: Windows 11 interactive Hello unlock, `same-user-attack.ps1` live run, `scan-memory-after-lock.ps1` live dump scan, Android instrumented tests (`AutofillSecurityInstrumentedTest.kt`) + Fold 7 / live push approval test, CWS/Edge store ID pinning, production sync/relay env checks, 2-week dual run, final name/license/icon polish.
