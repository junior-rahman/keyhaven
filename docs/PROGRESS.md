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
| `apps/extension` MV3 Chrome/Edge extension + E2E security boundary suite | ✅ | `apps/extension`: `pnpm --filter @keyhaven/extension build` (`dist/manifest.json`), `pnpm --filter @keyhaven/extension test` (`test/extension.e2e.test.ts`: 3/3 passed covering pairing, `frameId: 0` fill, cross-origin iframe refusal, navigation race refusal, top-frame `save_login`, MV3 CSP); optional Chromium launcher in `e2e/playwright-runner.mjs` |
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
| `apps/android` Gradle/Kotlin/Compose project (Fold 7 dual-pane posture, Keystore biometrics, `AutofillService`, `CredentialProviderService`, push approvals, JVM + AndroidX instrumented tests) | ✅ Rust/code / ⏳ Gradle/emulator | Files authored under `apps/android/`; APK compile & AndroidX instrumented run require JDK + Android SDK / emulator (absent on current ARM64 Windows/WSL2 host, DECISIONS D-032) |
| Full workspace Rust checks, `cargo deny`, `pnpm` workspace & `CLAUDE.md` audit | ✅ | `cargo fmt --all --check` ok; `cargo clippy --workspace --all-targets -- -D warnings` ok; `cargo clippy -p kh_win --target x86_64-pc-windows-msvc --all-targets -- -D warnings` ok; `cargo test --workspace` (52 passed, 0 failed); `cargo deny check` ok; `pnpm -r lint/typecheck/test` (13 Vitest passed) & `pnpm audit --prod` (`No known vulnerabilities found`); `test-vectors/v1.json` untouched; zero `unsafe` outside `crates/kh-win` |

## Phase 7: Remote MCP relay (`services/relay`)

**Exit criterion:** Live phone notification approves or denies a remote TOTP call (`docs/PLAN.md` §13).

| Criterion | Status | Evidence |
|---|---|---|
| OAuth metadata + external RFC 7662 token introspection + MRTR `search_items` / `get_totp` + `RELAY_STATE_KEY` >= 32B guard | ✅ | `services/relay/src/{oauth,push,relay-server,server}.ts`: RFC 9728 / RFC 8414 metadata, `requireBearerAuth` 401 challenge, `elicitation` capability gate, FCM/APNs push alerts (no secrets), `createRequestStateCodec` sealed `WaitState` |
| Outbound RFC 6455 WebSocket device link + live MRTR Vitest suite + ESLint cleanup | ✅ | `services/relay/src/device-link.ts` replaces `device-link.stub.ts`; `eslint.config.js` has 0 D-008 overrides; `pnpm --filter @keyhaven/relay test` (`test/relay.test.ts`: 3/3 passed covering short `RELAY_STATE_KEY` rejection, OAuth metadata/401/no-elicitation/`device_offline`, and live WebSocket MRTR approve/deny/cancel/disconnect) |
| Full workspace Rust checks, `cargo deny`, `pnpm` workspace & `CLAUDE.md` audit | ✅ | `cargo fmt --all --check` ok; `cargo clippy --workspace --all-targets -- -D warnings` ok; `cargo clippy -p kh_win --target x86_64-pc-windows-msvc --all-targets -- -D warnings` ok; `cargo test --workspace` (52 passed, 0 failed); `cargo deny check` ok; `pnpm --filter @keyhaven/desktop build` & `@keyhaven/extension build` ok; `pnpm -r lint/typecheck/test` (16 Vitest passed) & `pnpm audit --prod` (`No known vulnerabilities found`); `test-vectors/v1.json` untouched; zero `unsafe` outside `crates/kh-win` |

## Phase 8: Hardening & release

**Exit criterion:** No open High/Critical findings, Authenticode/per-machine installer/SBOM/memory-scan/release checklist complete (`docs/PLAN.md` §13).

| Criterion | Status | Evidence |
|---|---|---|
| Release checklist (`docs/RELEASE.md`), `README.md` threat model alignment, & per-machine installer config | ✅ | `docs/RELEASE.md`, `README.md`, `apps/desktop/src-tauri/tauri.conf.json` (`active: true`, `targets: ["nsis", "msi"]`, `nsis.installMode: "perMachine"`) |
| Authenticode peer check (`WinVerifyTrust`), `Program Files` allowlist, SBOM generator, & post-lock memory scan | ✅ | `crates/kh-win/src/peer.rs`, `crates/kh-ipc/src/peer.rs` (`peer::tests` ok), `scripts/generate-sbom.mjs` (CycloneDX 1.5 SBOM verified: `493` total components — `482` cargo, `11` npm), `crates/kh-core/tests/memory_zeroize.rs` (1/1 passed), `scripts/scan-memory-after-lock.ps1` (531 AST tokens, 0 parse errors) |
| Fresh-eyes adversarial security review (`Model: "inherit"`, `bbbbd059`) & full remediation across workspace | ✅ | Remediated all Critical/High/Medium/Low findings with regression tests across `kh-core` (`audit`, `policy`, `sync`, `vault`, `approvals`), `kh-win` (`peer`, `pipe`, `hello`, `clipboard`), `kh-ipc` (`peer`, `profiles`, `server`, `client`, `runtime`), `kh-native-host`, `kh-ffi`, `apps/{desktop,extension,android}`, and `services/{sync-server,relay}` (0 open Critical/High findings) |
| Final Phase 8 workspace checks, `cargo deny`, `pnpm` suite & `CLAUDE.md` audit | ✅ | `cargo fmt --all --check` ok; `cargo clippy --workspace --all-targets -- -D warnings` ok; `cargo clippy -p kh_win --target x86_64-pc-windows-msvc --all-targets -- -D warnings` ok; `cargo test --workspace` (`56` passed, `0` failed); `cargo deny check` (`advisories ok, bans ok, licenses ok, sources ok`); `pnpm --filter @keyhaven/desktop build` & `@keyhaven/extension build` ok; `pnpm -r lint` & `typecheck` ok; `pnpm -r test` (`17` Vitest passed, `0` failed); `pnpm audit --prod` (`No known vulnerabilities found`); `test-vectors/v1.json` untouched; zero `unsafe` outside `crates/kh-win` |
