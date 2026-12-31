# Final check (todo 47)

Checked on 2026-12-31, version `dbbe7c7`. The first call of the gate left out the container leg, because the script read only its first option. The script is repaired in this todo, and the gate ran again with the repaired script. The transcripts are in `final-gate.txt`.

| Check | Result |
| --- | --- |
| `scripts/ci-local.sh --ci --container` | all 16 legs pass, exit 0 |
| The same checks on GitHub | green for `a197013`: https://github.com/andrico21/dinstar-smpp-gw/actions/runs/52949478912, https://github.com/andrico21/dinstar-smpp-gw/actions/runs/52949478839. The run for `dbbe7c7` was still waiting for a machine when this file was written |
| Random input, 300 s for each of the 4 targets | no crash in 119 million runs. `decode-pdu` ran on `eb0cc77` and again on `dbbe7c7`, because `pdu.rs` changed in between; the other three ran on `eb0cc77` |
| `cargo mutants` on `dsgw-smpp-codec` and `dsgw-sms` | 876 changes: 545 noticed, 278 do not compile, 53 not noticed |
| Line coverage | 90.07 % of the lines, 88.77 % of the functions; 1433 tests, all pass |

The mutation test ran on `eb0cc77`. 45 of the 53 changes that no test noticed are in the codec (`dsgw-smpp-codec`, all in `pdu.rs`), and none of them is in a length, bound or terminator check. The other 8 are in `dsgw-sms`. 47 of the 53 change nothing (`|` and `^` with a bit that is free, a condition that the line above has already decided). The other 6 led to `536cf42`: two mutants in `count_chunks` (`>` to `>=` at render.rs:188 and render.rs:192, the count one too low at the limit), one in `split_labelled` (the `!` deleted at render.rs:168), and three on the single line segment.rs:330 (`&&` to `||`, `!=` to `==`, `==` to `!=` in `split_cluster`). Repeated on `dbbe7c7` for the three functions concerned: 31 changes, 23 noticed, 7 do not compile, 1 harmless one left.

## The goals and their evidence

"task-N" is the file `task-N-dinstar-smpp-gw.txt` in this folder.

| Goal | Proven by | Evidence |
| --- | --- | --- |
| IS-1 incoming SMS only to the owner, once | `inbound_unicode_sms_reaches_the_owner_once`, `two_lines_two_users_never_cross`, `three_parts_over_reconnects_arrive_once`, `two_ports_are_kept_apart_both_ways`, the container test | task-48, task-28, task-38 |
| IS-2 sending from Telegram, never twice | `outbound_sms_is_submitted_and_audited`, `the_same_update_twice_sends_one_sms`, `a_dropped_answer_is_unknown_and_not_sent_again`, `a_stop_during_a_submit_is_never_sent_again`, `retry_after_a_restart_sends_once` | task-48, task-29, task-31 |
| IS-3 the SIM of an answer is fixed, another one only if allowed | `each_answer_goes_to_its_own_correspondent`, `authorize_outbound_line_not_bound`, `ingest_sms_line_selection_of_a_foreign_line`; with the real gateway the probe sent an SMS from the right port for both SIMs | task-29, task-22, task-27, `docs/decisions/0001-device-transport.md` |
| IS-4 only allowed users, numbers and amounts | `authorize_outbound_prefix_not_allowed`, `authorize_outbound_rate_limit_per_minute`, `authorize_outbound_rate_limit_per_day_line`, `rate_counter_denied_writes_nothing` | task-22, task-29, task-31, task-19 |
| IS-5 no root, no rights, locked container | `root_with_euid_zero_is_refused_naming_effective`, `gid_zero_exits_4`, `apply_landlock_denies_reads_outside_the_plan`, `seccomp_accounting_closes`, the container test. Stricter than planned: GID 0 is never allowed | task-16, task-38, task-39 |
| IS-6 TLS 1.3 with a post-quantum key exchange, encrypted store and backups | `prefer_client_with_mlkem_server_negotiates_hybrid`, `require_client_with_hybrid_server_completes`, `client_config_default_offers_tls13_suites_only`, `tls_builder_guard` (task-15); `kx_observer_records_group` (task-18); `raw_scan_finds_no_plaintext` (task-19); `the_file_shows_no_fixture_text` (task-34); the first tries with TLS and age (task-6) | task-15, task-18, task-19, task-34, task-6 |
| IS-7 flexible logs without private data | `golden_rfc5424_line_is_exact_bytes`, `a_reload_changes_the_filter_and_names_the_gateway`, `a_broken_reload_logs_no_text_and_the_daemon_goes_on`, the log check of every e2e test | task-17, task-33, task-48 |
| IS-8 health and metrics | `daemon_answers_healthz_and_stops`, `readyz_waits_for_the_first_good_poll`, `metrics_are_served`, `metrics_encode_every_family`, `kx_observer_records_group`, the health check in the container test | task-18, task-33, task-38 |
| IS-9 runbook and probe | `probe_smpp_full_run`, `probe_smpp_reports_a_refused_bind`, `probe_smpp_keeps_an_existing_report`; ran against the real gateway, the owner approved the decision | task-25, task-26, task-27 |
| IS-10 the device behind one interface | the probe chose SMPP, so the old transport was not built (todos 42 to 44 are skipped by decision 0001); all tests of the rules run on a fake `DeviceTransport` | task-28, `docs/decisions/0001-device-transport.md` |
| IS-11 the strictest profile, checked by one script | the table above; the negative tests of `crates/xtask` | task-2, `final-gate.txt` |
| IS-12 container images | build, start and update in the container test (amd64). The release workflow for amd64 and arm64 is only checked by linters: it runs on the first version tag, so no arm64 image has been built yet | task-37, task-38, task-40 |
| IS-13 room for other channels | the traits `Messenger` and `DeviceTransport` with fakes; `docs/future-channels.md`, `docs/ha.md`; nothing beyond that is built | task-22, task-41 |
| IS-14 the project's own rules | `RUST_GUIDELINES.md` names commit `4b02a79`, which holds the overlays | task-45 |
| IS-15 newest stable Rust | `rust-version = "1.101"`, no `dead_code_pub_in_binary` exception | task-46 |

## Not proven here

- The whole program has not yet run against the real gateway and the real bot. Only the probe has. The owner starts that test.
- Whether `DELIVRD` of the gateway means "delivered" or only "sent" is open. A test with a phone that is switched off will show it.
