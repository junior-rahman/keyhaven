# Keyhaven Release Checklist (Phase 8)

Complete every item below before tagging a public release. All security invariants come from [PLAN.md](PLAN.md) and [CLAUDE.md](../CLAUDE.md).

## 1. Pre-release Naming & Metadata

- [ ] Resolve the pre-release naming conflict noted in `PLAN.md` §15 (`keyhaven` working name) if distributing publicly, or confirm final product identifier across `tauri.conf.json`, `Cargo.toml`, browser manifests, and Android `applicationId`.
- [ ] Bump versions consistently across `Cargo.toml`, `package.json` workspaces, `apps/desktop/src-tauri/tauri.conf.json`, `apps/extension/src/manifest.json`, and `apps/android/app/build.gradle.kts`.

## 2. Supply Chain, Lint, & Cross-Language Checks

- [ ] `cargo fmt --all --check` passes cleanly.
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes cleanly.
- [ ] `cargo clippy -p kh_win --target x86_64-pc-windows-msvc --all-targets -- -D warnings` passes cleanly.
- [ ] `cargo test --workspace` passes with 0 failures (including `kh_core` vectors, `vault_integration`, `sync_integration`, `memory_zeroize`, `proptest`, `kh_ipc` `ipc_security` + `same_user_attack`, `kh_cli`, `kh_native_host`, `kh_ffi`).
- [ ] `cargo deny check` reports `advisories ok, bans ok, licenses ok, sources ok`.
- [ ] `pnpm -r lint && pnpm -r typecheck && pnpm --filter @keyhaven/desktop build && pnpm --filter @keyhaven/extension build && pnpm -r test` all pass cleanly.
- [ ] `pnpm audit --prod` reports `No known vulnerabilities found`.
- [ ] `crates/kh-core/test-vectors/v1.json` is unmodified and matches cross-language libsodium test vectors.
- [ ] Zero `unsafe` code exists outside `crates/kh-win` (`unsafe_code = "deny"` and `clippy::undocumented_unsafe_blocks = "deny"` enforced).

## 3. Authenticode Signing & Per-Machine Windows Installer

- [ ] Provision Azure Trusted Signing (or an OV code-signing certificate) and sign all shipped Windows PE binaries:
  - `C:\Program Files\Keyhaven\Keyhaven.exe` (desktop core + Tauri UI)
  - `C:\Program Files\Keyhaven\keyhaven-mcp.exe` (signed packaged wrapper for `@keyhaven/mcp-server`; generic `node.exe` is intentionally excluded from `PeerAllowlist::default_windows_install()`)
  - `C:\Program Files\Keyhaven\kh.exe` (`crates/kh-cli`)
  - `C:\Program Files\Keyhaven\kh-native-host.exe` (`crates/kh-native-host`)
- [ ] Build the per-machine Windows installer (`apps/desktop/src-tauri/tauri.conf.json`: NSIS `installMode: "perMachine"` and WiX `.msi`) so binaries install under protected `C:\Program Files\Keyhaven` rather than user-writable `%LOCALAPPDATA%`.
- [ ] Sign the installer (`.exe` / `.msi`) and timestamp with RFC 3161 TSA.
- [ ] Verify on Windows 11 with a non-admin user session that:
  - `PeerAllowlist::default_windows_install()` accepts signed installed binaries from `C:\Program Files\Keyhaven` and `chrome.exe` / `msedge.exe` under `Program Files`.
  - Unsigned or user-writable copies (`C:\Users\<you>\...`) fail `WinVerifyTrust` / `PeerAllowlist::is_allowed` and are rejected by the named-pipe server.

## 4. Browser Extension & Mobile Builds

- [ ] Build `apps/extension` (`pnpm --filter @keyhaven/extension build`), verify `dist/manifest.json` keeps `all_frames: false`, and pin final published Chrome Web Store / Edge Add-ons extension ID in `crates/kh-native-host/manifests/com.keyhaven.native_host.json`.
- [ ] Assemble signed Android release APK / AAB in `apps/android` with JDK + Android SDK and run AndroidX instrumented autofill tests (`AutofillSecurityInstrumentedTest.kt`) against an emulator / Fold 7 hardware.
- [ ] Publish verified SHA-256 certificate digests and Digital Asset Links (`/.well-known/assetlinks.json`) for allowlisted native Android apps.

## 5. Memory, Attack, & SBOM Verification

- [ ] Run automated heap scan test: `cargo test -p kh_core --test memory_zeroize`.
- [ ] On Windows 11: unlock Keyhaven with a unique test master password canary (>= 16 chars), lock the vault, wait 2 seconds, and run:
  ```powershell
  .\scripts\scan-memory-after-lock.ps1 -Canary "<UNIQUE_TEST_CANARY>"
  ```
  Confirm `PASS: 0 occurrences of test canary found`.
- [ ] On Windows 11 with Keyhaven running: execute `.\tests\attack\same-user-attack.ps1` and verify all unauthorized pipe methods, squatter bindings, and handshake replays fail.
- [ ] Generate release CycloneDX 1.5 SBOM and archive it alongside release artifacts:
  ```bash
  node scripts/generate-sbom.mjs --out dist/keyhaven-sbom.cdx.json
  ```

## 6. Remote Relay & Sync Server Deployment Readiness

- [ ] Verify `services/sync-server` environment enforces strong >= 32-byte `SERVER_SECRET`, rate limiting enabled, SQLite/Postgres backups encrypted, and body logging disabled.
- [ ] Verify `services/relay` environment enforces >= 32-byte `RELAY_STATE_KEY`, strong `DEVICE_LINK_SECRET` (>= 32 chars), and external OAuth 2.0 RFC 7662 token introspection (never issuing tokens itself).

## 7. Pre-Cutover Dual Run & Fresh-Eyes Review

- [ ] Run fresh-eyes adversarial review against `docs/PLAN.md` §4 and close all `Critical` and `High` findings before shipping.
- [ ] Run Keyhaven alongside your existing password vault for **2 weeks** in daily use (desktop Windows Hello unlock, Chrome/Edge fill, CLI `kh`, Android Autofill, sync) before retiring the previous vault.
