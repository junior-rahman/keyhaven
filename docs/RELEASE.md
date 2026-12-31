# Keyhaven Release Checklist (Phase 8)

Complete every item below before tagging a public release. All security invariants come from [PLAN.md](PLAN.md) and [CLAUDE.md](../CLAUDE.md).

## 1. Pre-release Naming & Metadata

- [ ] *(needs Juel)* Resolve the pre-release naming conflict noted in `PLAN.md` §15 (`keyhaven` working name), choose a project license (`DECISIONS.md` D-006), replace clean placeholder/dev desktop icons (`apps/desktop/src-tauri/icons/`, `DECISIONS.md` D-039) with final release artwork if desired, and confirm final identifiers across `apps/desktop/src-tauri/tauri.conf.json`, crate `Cargo.toml` manifests, browser manifests, and Android `applicationId`.
- [ ] *(needs Juel)* Bump versions consistently across crate `Cargo.toml` files (`crates/*/Cargo.toml`, `apps/desktop/src-tauri/Cargo.toml`), `package.json` workspaces, `apps/desktop/src-tauri/tauri.conf.json`, `apps/extension/manifest.json`, `apps/android/app/build.gradle.kts`, and `scripts/generate-sbom.mjs` (`metadata.component.version`).

## 2. Supply Chain, Lint, & Cross-Language Checks

- [x] `cargo fmt --all --check` passes cleanly (verified on Windows `1.97.0` after final Rust edits, exit `0`).
- [x] `cargo clippy --workspace --all-targets -- -D warnings` passes cleanly (verified post-edits on both Windows `1.97.0` `aarch64-pc-windows-msvc` and WSL2 Ubuntu `aarch64-unknown-linux-gnu`, exit `0`).
- [x] `cargo clippy -p kh_win --target x86_64-pc-windows-msvc --all-targets -- -D warnings` passes cleanly (verified post-edits on WSL2 Ubuntu, exit `0`, plus native `aarch64-pc-windows-msvc` on Windows).
- [x] `cargo test --workspace` passes with 0 failures (verified post-edits: Windows `59/59` passed including `kh_ipc` pinning, `ipc_security` Windows Named Pipes, `same_user_attack`, and `native_host_e2e`; WSL2 Ubuntu `62/62` passed).
- [x] `cargo deny check` reports `advisories ok, bans ok, licenses ok, sources ok` (verified post-edits in WSL2 Ubuntu, exit `0`).
- [x] `pnpm -r lint && pnpm -r typecheck && pnpm --filter @keyhaven/desktop build && pnpm --filter @keyhaven/extension build && pnpm -r test` all pass cleanly (verified post-edits on Windows: all 5 TS packages lint + typecheck exit `0`, `17/17` Vitest passed; desktop & extension builds clean).
- [x] `pnpm audit --prod` reports `No known vulnerabilities found` (verified post-edits via `pnpm --registry=https://registry.npmjs.org/ audit --prod`, exit `0`; global user npm config uses `http://registry.npmjs.org/`).
- [x] `crates/kh-core/test-vectors/v1.json` is unmodified (`git diff` empty) and matches cross-language libsodium test vectors.
- [x] Zero `unsafe` code exists outside `crates/kh-win` (`unsafe_code = "deny"` and `clippy::undocumented_unsafe_blocks = "deny"` enforced by `Cargo.toml` and verified by Windows + Linux clippy exit `0`).

## 3. Authenticode Signing & Per-Machine Windows Installer

- [ ] *(needs Juel)* Provision Azure Trusted Signing (or an OV code-signing certificate) and sign all shipped Windows PE binaries installed under `C:\Program Files\Keyhaven\` (until a cert is purchased, `D-040` enables personal-use SHA-256 binary pinning; `Keyhaven.exe`, `kh.exe`, `kh-native-host.exe`, and `keyhaven-mcp.exe` are all built and bundled):
  - `C:\Program Files\Keyhaven\Keyhaven.exe` (desktop core + Tauri UI; built via `mainBinaryName: "Keyhaven"` / `[[bin]] name = "Keyhaven"`)
  - `C:\Program Files\Keyhaven\keyhaven-mcp.exe` (standalone Node 25 SEA binary for `@keyhaven/mcp-server`, bundled sidecar per `D-041`)
  - `C:\Program Files\Keyhaven\kh.exe` (`crates/kh-cli`, bundled sidecar)
  - `C:\Program Files\Keyhaven\kh-native-host.exe` (`crates/kh-native-host`, bundled sidecar)
- [x] Build the per-machine Windows installer (`apps/desktop/src-tauri/tauri.conf.json`: `bundle.targets: ["nsis", "msi"]`, `nsis.installMode: "perMachine"`, `wix.language: "en-US"`, all 3 sidecars in `tauri.windows.bundle.json`) via `scripts/build-windows-installer.ps1` -> produced `target\release\bundle\nsis\Keyhaven_0.1.0_arm64-setup.exe` and `target\release\bundle\msi\Keyhaven_0.1.0_arm64_en-US.msi` (unsigned).
- [ ] *(needs Juel)* Sign the installer (`.exe` / `.msi`) and timestamp with RFC 3161 TSA.
- [ ] *(needs Juel)* Verify on Windows 11 with a non-admin user session that:
  - `PeerAllowlist::default_windows_install()` accepts signed installed binaries from `C:\Program Files\Keyhaven` and `chrome.exe` / `msedge.exe` under `Program Files`.
  - Unsigned or user-writable copies (`C:\Users\<you>\...`) fail `WinVerifyTrust` / `BinaryPinStore` / `PeerAllowlist::is_allowed` and are rejected by the named-pipe server.

## 4. Browser Extension & Mobile Builds

- [ ] *(needs Juel)* Build `apps/extension` (`pnpm --filter @keyhaven/extension build`, verified `dist/manifest.json` `all_frames: false` and live Edge 158 unpacked autofill), and pin the final published Chrome Web Store / Edge Add-ons extension ID in `crates/kh-native-host/manifests/com.keyhaven.native_host.json` + HKCU registry.
- [ ] *(needs Juel)* Assemble a signed Android release APK / AAB in `apps/android` (Gradle 8.11.1 wrapper + `buildRustFfi` `libkh_ffi.so` for `arm64-v8a` & `x86_64` + `assembleDebug` / `testDebugUnitTest` verified) and run AndroidX instrumented autofill tests (`AutofillSecurityInstrumentedTest.kt`) against an Android 14+ emulator / Fold 7 hardware.
- [ ] *(needs Juel)* Publish verified SHA-256 certificate digests and Digital Asset Links (`/.well-known/assetlinks.json`) for allowlisted native Android apps.

## 5. Memory, Attack, & SBOM Verification

- [x] Run automated heap scan test: `cargo test -p kh_core --test memory_zeroize` (verified post-edits: passed `1/1` inside WSL2 Linux `/proc/self/mem` heap scan and `1/1` on Windows).
- [ ] *(needs Juel)* On Windows 11: unlock Keyhaven with a unique test master password canary (>= 16 chars), lock the vault, wait 2 seconds, and run:
  ```powershell
  .\scripts\scan-memory-after-lock.ps1 -Canary "<UNIQUE_TEST_CANARY>"
  ```
  Confirm `PASS: 0 occurrences of test canary found`.
- [ ] *(needs Juel)* On Windows 11 with Keyhaven running: execute `.\tests\attack\same-user-attack.ps1` and verify all unauthorized pipe methods, squatter bindings, and handshake replays fail.
- [x] Generate release CycloneDX 1.5 SBOM from the real Windows release workspace (`scripts/generate-sbom.mjs` updated for Windows `cmd.exe /d /s /c pnpm.cmd` and automatic parent dir creation; verified `dist/keyhaven-sbom.cdx.json` with `493` components — `482` cargo, `11` npm):
  ```powershell
  node scripts/generate-sbom.mjs --out dist/keyhaven-sbom.cdx.json
  ```

## 6. Remote Relay & Sync Server Deployment Readiness

- [ ] *(needs Juel)* Verify `services/sync-server` environment enforces strong >= 32-byte `SERVER_SECRET`, rate limiting enabled, SQLite/Postgres backups encrypted, and body logging disabled.
- [ ] *(needs Juel)* Verify `services/relay` environment enforces >= 32-byte `RELAY_STATE_KEY`, strong `DEVICE_LINK_SECRET` (>= 32 chars), and external OAuth 2.0 RFC 7662 token introspection (never issuing tokens itself).

## 7. Pre-Cutover Dual Run & Fresh-Eyes Review

- [ ] *(needs Juel)* Complete an external fresh-eyes adversarial review against `docs/PLAN.md` §4 (brief prepared in `docs/SECURITY-REVIEW-BRIEF.md`; beyond internal review `bbbbd059`) and close all `Critical` and `High` findings before shipping.
- [ ] *(needs Juel)* Run Keyhaven alongside your existing password vault for **2 weeks** in daily use (desktop Windows Hello unlock, Chrome/Edge fill, CLI `kh`, Android Autofill, sync) before retiring the previous vault.
