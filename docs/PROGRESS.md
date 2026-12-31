# Progress

One section per phase of `docs/PLAN.md` §13. Tick a criterion only with evidence: test names, command output or a CI link.

## Phase 0: repo, CI, lint, fmt, cargo-deny, pnpm workspace

**Exit criterion:** CI green on an empty build (Windows and Linux runners).

| Criterion | Status | Evidence |
|---|---|---|
| Rust toolchain pinned | ✅ | `rust-toolchain.toml` (1.97.0). DECISIONS D-001 |
| `cargo fmt --all --check` clean | ✅ | Local, Linux: no output, exit 0 |
| `cargo clippy --workspace --all-targets -- -D warnings` clean | ✅ | Local, Linux: `Finished`, 0 warnings |
| `cargo test --workspace` passes | ✅ | Local, Linux: `test result: ok. 14 passed; 0 failed` (kh_core). kh_ffi has 0 tests; kh_win is empty on Linux |
| kh-win compiles against `windows` 0.62 | ✅ type-check / ⏳ link | `cargo clippy -p kh_win --target x86_64-pc-windows-msvc --all-targets -- -D warnings`: `Finished`, 0 warnings. Linking and `cargo test -p kh_win` run only on the Windows CI job. DECISIONS D-005 |
| Every `unsafe` block has `// SAFETY:` | ✅ | Enforced by `clippy::undocumented_unsafe_blocks = "deny"` (D-003); kh-win passes |
| `cargo deny check` clean | ✅ | Local: `advisories ok, bans ok, licenses ok, sources ok` (1 warning: duplicate `syn` 2/3, transitive) |
| pnpm workspace: lint, typecheck, test | ✅ | Local (Node 22.23, pnpm 10.28.0): `pnpm -r lint` / `typecheck` / `test` all `Done` for mcp-server, sync-server and relay (no test files yet; `--passWithNoTests`) |
| `pnpm audit` | ✅ prod / ⚠️ dev | `pnpm audit --prod`: `No known vulnerabilities found`. Full audit: 1 moderate dev-only advisory (GHSA-g3hv-75wg-m249, via eslint). DECISIONS D-009 |
| GitHub Actions: Linux + Windows jobs | ⏳ | `.github/workflows/ci.yml`. Awaiting the first run on the Phase 0 PR |
| Dependabot (cargo, npm, actions) | ✅ | `.github/dependabot.yml` |
| PROGRESS.md and DECISIONS.md | ✅ | This file, `docs/DECISIONS.md` |

**Phase 0 is not done until the CI run is green on both runners.** Add the run link here when it is.

## Phase 1: `kh-core` SQLite vault, manifest, audit, proptest & fuzzing

**Exit criterion:** Vectors pass. Rollback and truncation tests pass. Fuzz the parsers for 10 min with no crashes (`docs/PLAN.md` §13).

| Criterion | Status | Evidence |
|---|---|---|
| KDF/AEAD vectors (`test-vectors/v1.json`) pass untouched | ✅ | `cargo test --workspace`: `aead::tests::kdf_matches_libsodium`, `aead::tests::aead_matches_libsodium_and_fails_closed` (`test-vectors/v1.json` unchanged) |
| Argon2 bounds (floor & ceiling) and salt length refused | ✅ | `aead::tests::weak_parameters_are_refused`, `keys::tests::kdf_bounds_and_salt_length_enforced`, `vault_integration::weak_argon2_params_refused_on_create_and_open` |
| Vault create / open / unlock / recovery unlock / lock + SQLite CRUD | ✅ | `crates/kh-core/src/store.rs` + `vault.rs`: `vault_integration::create_unlock_lock_and_default_256mib_kdf`, `crud_roundtrip_and_tombstone_delete`, `sqlite_file_contains_no_plaintext_secrets` |
| Atomic single-transaction writes + rollback / missing / unknown detection | ✅ | `manifest::tests::an_old_row_put_back_on_disk_is_caught`, `missing_and_unknown_rows_are_caught_by_verify_all`, `vault_integration::restoring_older_row_is_detected_as_rolled_back`, `whole_file_rollback_detected_via_min_manifest_counter` |
| Audit hash-chain truncation and middle-edit detection | ✅ | `audit::tests::chain_detects_edits_and_truncation`, `vault_integration::audit_truncation_and_middle_tampering_detected` |
| `proptest` for item JSON round-trip and `site_matches` | ✅ | `crates/kh-core/tests/proptests.rs`: `item_payload_roundtrip_and_padding`, `site_matches_properties` (2 passed) |
| `cargo-fuzz` on parsers for 10 min with 0 crashes | ✅ | WSL2 Ubuntu (`aarch64-unknown-linux-gnu`): `cargo +nightly fuzz run fuzz_parsers -- -max_total_time=600 -print_final_stats=1` -> `Done 2251198 runs in 603 second(s)` (`average_exec_per_sec: 3733`, `new_units_added: 12119`, `peak_rss_mb: 567`, 0 crashes) |
| Full workspace fmt / clippy / tests / `cargo deny` | ✅ | WSL2 Ubuntu: `cargo fmt --all --check` ok; `cargo clippy --workspace --all-targets -- -D warnings` ok; `cargo clippy -p kh_win --target x86_64-pc-windows-msvc --all-targets -- -D warnings` ok; `cargo test --workspace` (18 unit + 2 proptests + 7 integration = 27 passed, 0 failed); `cargo deny check` (`advisories ok, bans ok, licenses ok, sources ok`) |

## Phase 2: Tauri desktop app, `kh-ipc` pipe server, peer identity, Hello quick-unlock, approval window

**Exit criterion:** Manual: unlock with Hello. Automated: a pipe squatter is refused, and an unknown binary is refused (`docs/PLAN.md` §13).

| Criterion | Status | Evidence |
|---|---|---|
| `kh-core` Phase 2 primitives (approvals hardening, generator, quick unlock, sealed docs, audit reader) | ✅ | `crates/kh-core`: 25 unit + 2 proptests + 8 vault integration tests passing (`cargo test --workspace`) |
| `kh-win` user-SID DACL pipe, SID lookup, excluded clipboard | ✅ cross-compile / ⏳ Windows run | `crates/kh-win/src/{sid,pipe,clipboard}.rs`; `cargo clippy -p kh_win --target x86_64-pc-windows-msvc --all-targets -- -D warnings` passes with 0 warnings (linking & Windows Hello GUI tests require Windows runner / MSVC) |
| `kh-ipc` pipe/socket server, mutual HMAC handshake, peer allowlist, 64 KiB cap, 8-method allowlist | ✅ | `crates/kh-ipc/tests/ipc_security.rs` (6/6 passed): `pipe_squatter_is_refused_on_bind_and_client_handshake`, `unknown_binary_is_refused`, `replayed_handshake_proof_is_refused`, `forbidden_pipe_methods_are_refused`, `oversized_frame_over_64kib_is_rejected`, `authenticated_ai_flow_enforces_policy_and_approvals` |
| `apps/desktop` Tauri 2 backend + TypeScript UI (unlock/setup/Hello, vault list, detail + 30s copy clear, generator, 1s-hold approval modal, AI activity, pairing profiles, settings) | ✅ | `apps/desktop/src-tauri` compiles & passes `clippy -D warnings`; `pnpm --filter @keyhaven/desktop build`, `pnpm -r lint`, `pnpm -r typecheck`, `pnpm -r test` (`src/state.test.ts`: 4/4 passed), `pnpm audit --prod` (`No known vulnerabilities found`) |
| Full workspace Rust checks + `cargo deny` | ✅ | `cargo fmt --all --check` ok; `cargo clippy --workspace --all-targets -- -D warnings` ok; `cargo test --workspace` (41 passed, 0 failed); `cargo deny check` (`advisories ok, bans ok, licenses ok, sources ok`) |
| Manual Windows Hello quick-unlock & Windows named-pipe integration test | ⏳ | Requires Windows MSVC Build Tools / Windows CI runner + interactive TPM/Hello session |

## Phase 3: MCP server (`apps/mcp-server`), thin CLI (`crates/kh-cli`), and same-user attack tests

**Exit criterion:** Prompt-injection canary test fails to exfiltrate; same-user attack script fails every exploit; CLI works (`docs/PLAN.md` §13).

| Criterion | Status | Evidence |
|---|---|---|
| `kh-ipc` search filters/metadata & locked vault empty response | ✅ | `crates/kh-ipc/src/{protocol,runtime}.rs`, `tests/ipc_security.rs` (6/6 passed): `site` filter, `limit` (1..=25), `tags`, `updatedAt`, `{ locked: true, items: [] }` when locked |
| `apps/mcp-server` 5 tools + hardened `CoreClient` + `eslint` cleanup | ✅ | `apps/mcp-server/src/{core-client,server,index,tools/*}.ts`; `pnpm -r lint`, `pnpm -r typecheck` clean; `apps/mcp-server` Vitest (`test/mcp.test.ts`: 3/3 passed including `InMemoryTransport` MCP handshake, squatter rejection, 64 KiB frame cap, and canary prompt-injection zero-exfiltration) |
| `crates/kh-cli` (`kh`) thin client (`status`, `search`, `get`, `generate`, desktop-only `profile`) | ✅ | `crates/kh-cli/{src/lib.rs,src/main.rs,tests/cli_integration.rs}`: `cargo test -p kh_cli` (`cli_integration`: 1/1 passed) |
| Same-user hostile attack tests (Rust + PowerShell) | ✅ Rust / ✅ PS1 syntax | `crates/kh-ipc/tests/same_user_attack.rs` (`hostile_same_user_ai_cannot_bypass_allowlist_approve_unlock_or_leak_canary`: 1/1 passed); `tests/attack/same-user-attack.ps1` validated via Windows PowerShell `[System.Management.Automation.Language.Parser]::ParseFile` (0 parse errors, 1491 tokens; live Windows named-pipe run requires running desktop app on Windows) |
| Full workspace Rust checks, `cargo deny`, `pnpm` workspace & `CLAUDE.md` audit | ✅ | `cargo fmt --all --check` ok; `cargo clippy --workspace --all-targets -- -D warnings` ok; `cargo clippy -p kh_win --target x86_64-pc-windows-msvc --all-targets -- -D warnings` ok; `cargo test --workspace` (43 passed, 0 failed); `cargo deny check` ok; `pnpm -r lint/typecheck/test` (7 Vitest passed) & `pnpm audit --prod` (`No known vulnerabilities found`); `test-vectors/v1.json` untouched; zero `unsafe` outside `crates/kh-win` |

## Phase 4: Native host (`crates/kh-native-host`), MV3 extension (`apps/extension`), tab-bound fill, and `reveal_field`

**Exit criterion:** Look-alike domain and `*.github.io` cases are refused end to end (`docs/PLAN.md` §13).

| Criterion | Status | Evidence |
|---|---|---|
| `kh-ipc` origin-gated extension reveal + single-use pairing challenge + desktop command | ✅ | `crates/kh-ipc/src/{protocol,runtime,profiles}.rs`, `apps/desktop/src-tauri/src/lib.rs` (`extension_begin_pairing`): `profiles::tests::extension_pairing_is_single_use_and_verified_in_constant_time` (1/1) & `ipc_security::extension_reveal_requires_matching_tab_origin_and_respects_strict_mode` (7/7 `ipc_security` passed) |
| `apps/mcp-server` gated `reveal_field` tool + canary test | ✅ | `apps/mcp-server/src/{tools/reveal-field,server}.ts`, `test/mcp.test.ts` (4/4 passed): default denial & approved `outputSchema` checks, canary secret never leaked |
| `crates/kh-native-host` Chrome/Edge Native Messaging host (`verify_browser_parent`, framing, manifest validation, E2E) | ✅ | `crates/kh-native-host/{src/lib.rs,src/main.rs,manifests/com.keyhaven.native_host.json,tests/native_host_e2e.rs}` (`native_host_e2e`: 2/2 passed covering one-time pairing, look-alikes, `alice.github.io` vs `mallory.github.io`, `https://192.168.1.50:8080` IP match/refusal, Strict mode presence, `save_login`, 64 KiB cap, extension ID validation) |
| `apps/extension` MV3 Chrome/Edge extension + live Edge unpacked & native-messaging link verification | ✅ | `apps/extension/scripts/build.mjs` bundles classic IIFE `dist/content.js` (`dist/manifest.json` keeps `all_frames: false`); `pnpm --filter @keyhaven/extension test` (`3/3` passed); fixed Windows `\\?\` verbatim canonical paths + Windows `System32\cmd.exe` native-messaging trampoline in `kh-ipc`/`kh-native-host` (`D-042`); live Edge `158.0.4370.61` (`idpjalpclioejocghfocjkecnllkaebn`) -> `kh-native-host.exe` -> isolated `target\release\Keyhaven.exe` pipe returned structured JSON (`{"error":"extension profile not paired in Keyhaven app: ...","ok":false,"paired":false}`, zero `-101` native errors), enforced tab-command block (`privileged_command_from_tab_rejected`), refused `evil.example` (`origin_mismatch`), and filled matching top-frame fake login DOM cleanly |
| Full workspace Rust checks, `cargo deny`, `pnpm` workspace & `CLAUDE.md` audit | ✅ | `cargo fmt --all --check` ok; `cargo clippy --workspace --all-targets -- -D warnings` ok; `cargo clippy -p kh_win --target x86_64-pc-windows-msvc --all-targets -- -D warnings` ok; `cargo test --workspace` (47 passed, 0 failed); `cargo deny check` ok; `pnpm -r lint/typecheck/test` (11 Vitest passed) & `pnpm audit --prod` (`No known vulnerabilities found`); `test-vectors/v1.json` untouched; zero `unsafe` outside `crates/kh-win` |

## Phase 5: Zero-knowledge Sync Server (`services/sync-server`) and Desktop Sync Client (`crates/kh-core`)

**Exit criterion:** Two devices converge. Rollback is rejected with 409. Server DB dump has no plaintext (`docs/PLAN.md` §13).

| Criterion | Status | Evidence |
|---|---|---|
| `services/sync-server` zero-knowledge auth, prelogin, add-device approval, recovery login, rate limiting, `GET/PUT` items sync | ✅ | `services/sync-server/src/{schema,rate-limit,auth,items,app,index}.ts`; `test/sync.test.ts` (2/2 passed: fake prelogin stability, rate-limit `429`, pending device `403` -> approval code -> login, recovery login, `400` invalid PUT, `409` stale `If-Match` & `ver <= current.ver`, two-device convergence, raw SQLite DB dump zero plaintext/secret check) |
| `kh-core` recovery auth verifier & trait-based encrypted sync (`sync.rs`, replica init, AEAD verify-before-store) | ✅ | `crates/kh-core/src/{keys,vault,sync}.rs`: `keys::tests::recovery_auth_verifier_is_domain_separated_from_recovery_key` (26/26 `kh_core` unit tests) & `tests/sync_integration.rs` (3/3 passed: `two_devices_converge_across_create_update_and_delete`, `concurrent_edit_triggers_409_conflict_copy_and_converges_without_data_loss`, `tampered_ciphertext_and_remote_rollback_are_rejected`) |
| Full workspace Rust checks, `cargo deny`, `pnpm` workspace & `CLAUDE.md` audit | ✅ | `cargo fmt --all --check` ok; `cargo clippy --workspace --all-targets -- -D warnings` ok; `cargo clippy -p kh_win --target x86_64-pc-windows-msvc --all-targets -- -D warnings` ok; `cargo test --workspace` (51 passed, 0 failed); `cargo deny check` ok; `pnpm -r lint/typecheck/test` (13 Vitest passed) & `pnpm audit --prod` (`No known vulnerabilities found`); `test-vectors/v1.json` untouched; zero `unsafe` outside `crates/kh-win` |

## Phase 6: Android (`crates/kh-ffi` UniFFI + `apps/android` Kotlin/Compose for Fold 7)

**Exit criterion:** Fills in Chrome and two allowlisted apps. A wrong-signature app is refused (`docs/PLAN.md` §13).

| Criterion | Status | Evidence |
|---|---|---|
| `crates/kh-ffi` wired to `kh-core` (`Vault`, Keystore device unlock, `match_for_autofill`, DAL + cert + browser allowlist) | ✅ | `crates/kh-ffi/{Cargo.toml,src/lib.rs,src/android_match.rs,tests/android_autofill_ffi.rs}`: `ffi_lifecycle_keystore_unlock_chrome_and_app_cert_matching` (1/1 passed: Keystore unlock, Chrome fill + look-alike/`mallory.github.io`/unlisted-browser refusal, `com.github.android` pinned app + `com.chase.sig.android` DAL app fill, wrong-signature impersonator refused) |
| `apps/android` Gradle wrapper, `libkh_ffi.so` native core, debug APK, & JVM unit tests | ✅ debug APK + native `.so` + JVM tests / ⏳ emulator | Added Gradle 8.11.1 wrapper (`apps/android/{gradlew,gradlew.bat,gradle/wrapper/*}`), `.gitignore` exclusions for `.gradle`/`.kotlin`/`app/build`/`jniLibs`, `buildRustFfi` task via `cargo ndk` (`NDK 27.2.12479018`), `uniffi 0.32.2` Kotlin bindings (`uniffi/kh_ffi/kh_ffi.kt`), `VaultBridge.kt` (`UniFfiVaultAdapter` / `NativePreOpenAdapter`, demo fallback only when `.so` absent), API 35 `CredentialProviderService` fix, pure-Kotlin DAL JSON parser, and `VaultBridgeTest.kt`. `.\gradlew.bat testDebugUnitTest assembleDebug` exited `0` -> `apps/android/app/build/outputs/apk/debug/app-debug.apk` (`37,051,241` bytes, SHA-256 `6cc754ed5db789c926b8fc264c24e680c1a5f235aacbe3c503b0e186a137a7ba`) containing `lib/arm64-v8a/libkh_ffi.so` (`4,657,616` B) & `lib/x86_64/libkh_ffi.so` (`4,441,136` B). Blocked on MuMu emulator (`vms\base.gmadoa` only, no VM created/running, `adb connect 127.0.0.1:{16384,7555}` refused `10061`) |
| Full workspace Rust checks, `cargo deny`, `pnpm` workspace & `CLAUDE.md` audit | ✅ | `cargo fmt --all --check` ok; `cargo clippy --workspace --all-targets -- -D warnings` ok; `cargo clippy -p kh_win --target x86_64-pc-windows-msvc --all-targets -- -D warnings` ok; `cargo test --workspace` (52 passed, 0 failed); `cargo deny check` ok; `pnpm -r lint/typecheck/test` (13 Vitest passed) & `pnpm audit --prod` (`No known vulnerabilities found`); `test-vectors/v1.json` untouched; zero `unsafe` outside `crates/kh-win` |

## Phase 7: Remote MCP relay (`services/relay`)

**Exit criterion:** A client without elicitation gets a clean refusal. Desktop offline gives `device_offline` (`docs/PLAN.md` §13). *(Open manual test: live phone notification approves or denies a remote TOTP call.)*

| Criterion | Status | Evidence |
|---|---|---|
| Client without elicitation gets a clean refusal; desktop offline returns `device_offline` (`docs/PLAN.md` §13) | ✅ | `services/relay/test/relay.test.ts`: Vitest MRTR tests verify missing `elicitation` capability receives a clean refusal and a disconnected desktop WebSocket returns `device_offline` |
| OAuth metadata + external RFC 7662 token introspection + MRTR `search_items` / `get_totp` + `RELAY_STATE_KEY` >= 32B guard | ✅ | `services/relay/src/{oauth,push,relay-server,server}.ts`: RFC 9728 / RFC 8414 metadata, `requireBearerAuth` 401 challenge, `elicitation` capability gate, FCM/APNs push alerts (no secrets), `createRequestStateCodec` sealed `WaitState` |
| Outbound RFC 6455 WebSocket device link + live MRTR Vitest suite + ESLint cleanup | ✅ | `services/relay/src/device-link.ts` replaces `device-link.stub.ts`; `eslint.config.js` has 0 D-008 overrides; `pnpm --filter @keyhaven/relay test` (`test/relay.test.ts`: 3/3 passed covering short `RELAY_STATE_KEY` rejection, OAuth metadata/401/no-elicitation/`device_offline`, and live WebSocket MRTR approve/deny/cancel/disconnect) |
| Full workspace Rust checks, `cargo deny`, `pnpm` workspace & `CLAUDE.md` audit | ✅ | `cargo fmt --all --check` ok; `cargo clippy --workspace --all-targets -- -D warnings` ok; `cargo clippy -p kh_win --target x86_64-pc-windows-msvc --all-targets -- -D warnings` ok; `cargo test --workspace` (52 passed, 0 failed); `cargo deny check` ok; `pnpm --filter @keyhaven/desktop build` & `@keyhaven/extension build` ok; `pnpm -r lint/typecheck/test` (16 Vitest passed) & `pnpm audit --prod` (`No known vulnerabilities found`); `test-vectors/v1.json` untouched; zero `unsafe` outside `crates/kh-win` |
| Live phone notification approves or denies a remote TOTP call | ⏳ open manual test | Phase 6/7 Android device app has not been built or tested on hardware/emulator yet (relay FCM/APNs dispatch and WebSocket MRTR round-trip are verified in Vitest only) |

## Phase 8: Hardening & release

**Exit criterion:** No open High findings (`docs/PLAN.md` §13). *Met only by the internal fresh-eyes adversarial review (subagent `bbbbd059`, `Model: "inherit"`), not yet by an external/outside review.*

| Criterion | Status | Evidence |
|---|---|---|
| Release checklist (`docs/RELEASE.md`), `README.md`, `docs/SECURITY-REVIEW-BRIEF.md`, & per-machine installer | ✅ installers built / ⏳ signing | `docs/RELEASE.md` (`12` checked / `14` needs Juel / `0` open / `26` total), `README.md`, `docs/SECURITY-REVIEW-BRIEF.md`; `Keyhaven.exe` (`Cargo.toml` + `tauri.conf.json` + geometric icon set `D-039`) + all 3 sidecars (`kh.exe`, `kh-native-host.exe`, Node 25 SEA `keyhaven-mcp.exe` per `D-041` verified with stdio `initialize`) bundled via `tauri.windows.bundle.json` & `scripts/build-windows-installer.ps1` -> `target\release\bundle\nsis\Keyhaven_0.1.0_arm64-setup.exe` (`23,167,381` B, SHA-256 `3be8b843ace4a475f27e07adb8bda0ce4001497d6993a6fb50e59fac61987666`) & `target\release\bundle\msi\Keyhaven_0.1.0_arm64_en-US.msi` (`35,815,424` B, SHA-256 `7334ac6bcdc57245512d8ac2486c06220c41409f9f826f1c7b74fead986d6391`) |
| Authenticode peer check, personal SHA-256 pinning (`D-040`), SBOM generator, & post-lock memory scan | ✅ Windows SBOM + memory scan / ⏳ Windows PS1 run | `crates/kh-win/src/peer.rs` (`WinVerifyTrust`), `crates/kh-ipc/src/{peer.rs,client.rs}` (`BinaryTrustMode::SignedOrPinnedSha256`, `BinaryPinStore`, `strip_windows_verbatim_prefix`, `System32\cmd.exe` trampoline check; `kh_ipc` `8/8` unit tests passed on Windows & WSL), `scripts/generate-sbom.mjs` -> `dist/keyhaven-sbom.cdx.json` (`493` CycloneDX 1.5 components: `482` cargo, `11` npm), `crates/kh-core/tests/memory_zeroize.rs` (`1/1` passed on WSL & Windows), `scripts/scan-memory-after-lock.ps1` AST-parsed only (manual Windows dump pending) |
| Internal fresh-eyes adversarial review (`Model: "inherit"`, `bbbbd059`) & workspace remediations | ✅ internal only | Remediated all Critical/High/Medium/Low findings found internally across workspace (0 open High findings internally; does not replace an outside review — see `docs/SECURITY-REVIEW-BRIEF.md`) |
| Full post-edit Windows (`1.97.0`) & WSL2 Ubuntu workspace test/audit sweeps | ✅ | Windows (`1.97.0-aarch64-pc-windows-msvc`): `cargo fmt --all --check` exit `0`, `cargo clippy --workspace --all-targets --locked -- -D warnings` exit `0`, `cargo test --workspace --locked` (`59/59` passed), `pnpm -r lint/typecheck/test` (`17/17` Vitest passed), `pnpm --registry=https://registry.npmjs.org/ audit --prod` (`No known vulnerabilities found`). WSL2 Ubuntu: `cargo clippy --workspace --all-targets -- -D warnings` exit `0`, `cargo clippy -p kh_win --target x86_64-pc-windows-msvc --all-targets -- -D warnings` exit `0`, `cargo test --workspace` (`62/62` passed), `cargo deny check` (`advisories ok, bans ok, licenses ok, sources ok`). `test-vectors/v1.json` untouched; zero `unsafe` outside `crates/kh-win` |
| Code signing | ⏳ not done / needs Juel | Needs code-signing certificate purchase (Azure Trusted Signing or OV cert) and Authenticode signing of shipped Windows PE binaries + NSIS/MSI installers (`docs/PLAN.md` §13, §15); interim personal-use SHA-256 pinning active (`D-040`) |
| External review | ⏳ not done / needs Juel | Needs an outside security reviewer (`docs/SECURITY-REVIEW-BRIEF.md` prepared); only the internal fresh-eyes review (`bbbbd059`, `Model: "inherit"`) has run (`docs/PLAN.md` §13) |
| 2-week dual run (old vault plus Keyhaven) | ⏳ not done / needs Juel | Needs 2 weeks of parallel daily use before retiring the previous password vault (`docs/PLAN.md` §13) |
| Rename and license selection | ⏳ not done / needs Juel | Needs final product name (`docs/PLAN.md` §15 `keyhaven` working-name conflict) and project license (`docs/DECISIONS.md` D-006) |
| Public release and final artwork | ⏳ not done / needs Juel | Geometric dev icons shipped (`D-039`); custom release branding artwork (if desired), extension store ID pin, signed Android release AAB + DAL publish, and release tag remain (`docs/PLAN.md` §13) |

### Open manual / skipped items
- Phase 2 Windows Hello unlock test by hand & interactive desktop-UI extension pairing/unlock (release `Keyhaven.exe` WebView2 does not expose CDP and `kh-ipc` intentionally forbids headless unlock/pairing RPCs).
- `tests/attack/same-user-attack.ps1` and `scripts/scan-memory-after-lock.ps1` never executed live on Windows (only PowerShell AST-parsed so far).
- Phase 6/7 Android device run: `app-debug.apk` includes `libkh_ffi.so` (`arm64-v8a` + `x86_64`), but MuMu has only `vms\base.gmadoa` (no VM created/running; ADB `16384`/`7555` refused `10061`), and Fold 7 hardware/instrumented tests (`AutofillSecurityInstrumentedTest.kt`) + live push approval test remain for Juel.
- Windows installer execution (not installed on host so Juel can install and run the Windows Hello test) & non-admin installed PE verification + Authenticode signing.
- `docs/RELEASE.md`: `12` checked / `14` needs Juel / `0` open (`26` total).
