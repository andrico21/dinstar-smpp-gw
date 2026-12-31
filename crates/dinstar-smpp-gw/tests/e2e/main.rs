//! The end-to-end integration test: the real daemon against both fakes.
//!
//! Part of [dinstar-smpp-gw](https://github.com/andrico21/dinstar-smpp-gw).

extern crate alloc;

#[cfg(test)]
mod support;

#[cfg(test)]
#[expect(
    clippy::missing_errors_doc,
    clippy::missing_panics_doc,
    reason = "test code is not rendered API documentation"
)]
#[expect(clippy::panic_in_result_fn, reason = "a test fails by panicking")]
mod tests {
    use core::error::Error;
    use std::fs;

    use bytes::Bytes;
    use dsgw_core::{InterfaceVersion, PiiMode};
    use dsgw_smpp_codec::{CommandStatus, KnownStatus, Pdu};
    use dsgw_testkit::{ScriptedResponse, SubmitAnswer};
    use serde_json::{Value, json};

    use super::support::{
        ANNA, BORIS, CLARA, FORUM, IN_LONG, IN_ONE, IN_TWO, LINE_A, LINE_B, OUT_CROSS, OUT_LONG,
        OUT_ONE, OUT_TWO, OWNER, SECOND, STORAGE_KEYS, STRANGER, World, add_work_line,
        callback_update, check_log, command_update, find, logs, logs_text, long_part,
        member_update, receipt_text, reply_update, request_chat_id, topic_update, two_ports,
    };

    /// Pins that an inbound Unicode SMS reaches the owner once.
    ///
    /// The `deliver_sm` becomes exactly one `sendMessage` in the owner
    /// chat with the §R6.6 direct-mode layout, the SMSC gets its
    /// `deliver_sm_resp` with status OK, and a second inbound message is
    /// delivered as exactly the second (and last) text.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn inbound_unicode_sms_reaches_the_owner_once() -> Result<(), Box<dyn Error>> {
        let world = World::new(|config| {
            config.gateway.interface_version = InterfaceVersion::V34;
            Ok(())
        })
        .await?;
        let daemon = world.start().await?;
        world.sms(ANNA, LINE_A, IN_ONE)?;
        let first = world.wait_text(OWNER, IN_ONE).await?;
        let first_text = first
            .body
            .get("text")
            .and_then(Value::as_str)
            .ok_or("the first sendMessage carries no text")?;
        assert!(
            first_text.starts_with("SMS | Personal SIM (port 0)\n"),
            "the header: {first_text}"
        );
        assert!(
            first_text.contains(&format!("From: {ANNA}\n")),
            "the From line: {first_text}"
        );
        let received_line = first_text
            .lines()
            .find(|line| line.starts_with("Received: "))
            .ok_or("the Received line")?;
        let received = received_line
            .strip_prefix("Received: ")
            .ok_or("the Received prefix")?;
        let time = received
            .strip_suffix(" UTC")
            .ok_or("the received time is UTC")?;
        assert_eq!(
            time.chars().count(),
            19,
            "the received time is 19 characters: {time}"
        );
        assert!(
            first_text.ends_with(&format!("\n\n{IN_ONE}")),
            "the text body: {first_text}"
        );
        assert!(
            first.body.get("parse_mode").is_none(),
            "no parse_mode in the body: {:?}",
            first.body
        );
        let resp_ok = world
            .smsc()
            .wait_for(
                |server| {
                    server.received().iter().any(|pdu| {
                        pdu.command.as_ref().is_some_and(|command| {
                            matches!(command.pdu, Pdu::DeliverSmResp(_))
                                && command.header.command_status
                                    == CommandStatus::Known(KnownStatus::EsmeRok)
                        })
                    })
                },
                super::support::TEST_TIMEOUT,
            )
            .await;
        assert!(resp_ok, "the deliver_sm_resp with status OK never arrived");
        world.sms(ANNA, LINE_A, IN_TWO)?;
        let second = world.wait_text(OWNER, IN_TWO).await?;
        let second_text = second
            .body
            .get("text")
            .and_then(Value::as_str)
            .ok_or("the second sendMessage carries no text")?;
        let second_received_line = second_text
            .lines()
            .find(|line| line.starts_with("Received: "))
            .ok_or("the second Received line")?;
        let second_received = second_received_line
            .strip_prefix("Received: ")
            .ok_or("the second Received prefix")?;
        let second_time = second_received
            .strip_suffix(" UTC")
            .ok_or("the second received time is UTC")?;
        assert_eq!(
            second_time.chars().count(),
            19,
            "the second received time is 19 characters: {second_time}"
        );
        let texts = world.sent_texts(OWNER);
        assert_eq!(texts.len(), 2, "the texts sent to the owner: {texts:?}");
        let first_expected =
            format!("SMS | Personal SIM (port 0)\nFrom: {ANNA}\nReceived: {time} UTC\n\n{IN_ONE}");
        assert_eq!(texts.first(), Some(&first_expected), "the first text");
        let second_expected = format!(
            "SMS | Personal SIM (port 0)\nFrom: {ANNA}\nReceived: {second_time} UTC\n\n{IN_TWO}"
        );
        assert_eq!(texts.get(1), Some(&second_expected), "the second text");
        daemon.stop().await?;
        world.audit(false)?;
        Ok(())
    }

    /// Pins that an outbound `/sms` update is submitted to the SMSC and
    /// the audit of the world passes with `sent = true`: the `sms_` event
    /// is in the log and no fixture value leaked.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn outbound_sms_is_submitted_and_audited() -> Result<(), Box<dyn Error>> {
        let world = World::new(|_config| Ok(())).await?;
        let daemon = world.start().await?;
        let update = json!({
            "update_id": 1_i64,
            "message": {
                "message_id": 1_i64,
                "chat": { "id": OWNER, "type": "private" },
                "from": { "id": OWNER, "first_name": "owner", "is_bot": false },
                "text": format!("/sms {ANNA} {IN_ONE}"),
            },
        });
        world.api().push_update(update);
        let submitted = world
            .smsc()
            .wait_for(
                |server| !server.submits().is_empty(),
                super::support::TEST_TIMEOUT,
            )
            .await;
        assert!(submitted, "the submit_sm never arrived");
        daemon.stop().await?;
        world.audit(true)?;
        Ok(())
    }

    /// Pins that the same update delivered twice sends one SMS: the
    /// first `submit_sm` goes to Boris with `OUT_ONE`, and the second
    /// (and last) submit only after the later update with `OUT_TWO`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_same_update_twice_sends_one_sms() -> Result<(), Box<dyn Error>> {
        let world = World::new(|_config| Ok(())).await?;
        let daemon = world.start().await?;
        let update = command_update(700, OWNER, &format!("/sms {BORIS} {OUT_ONE}"));
        world.api().push_sticky_update(update.clone());
        let _first = world.wait_submits(1).await;
        world.api().push_update(update);
        world.api().push_sticky_update(command_update(
            701,
            OWNER,
            &format!("/sms {BORIS} {OUT_TWO}"),
        ));
        let all = world.wait_submits(2).await;
        assert_eq!(
            all,
            vec![
                ("79997654321".to_owned(), OUT_ONE.to_owned()),
                ("79997654321".to_owned(), OUT_TWO.to_owned()),
            ],
            "the submits of the world"
        );
        daemon.stop().await?;
        world.audit(true)?;
        Ok(())
    }

    /// Pins that a long reply goes out in two parts with one reference.
    ///
    /// The reply update targets the inbound message, both submits carry
    /// the UDH header with the same reference, and the joined payloads
    /// are exactly the UTF-16BE octets of `OUT_LONG`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_long_reply_goes_out_in_two_parts() -> Result<(), Box<dyn Error>> {
        let world = World::new(|_config| Ok(())).await?;
        let daemon = world.start().await?;
        world.sms(ANNA, LINE_A, IN_ONE)?;
        let _inbound = world.wait_text(OWNER, IN_ONE).await?;
        world
            .api()
            .push_sticky_update(reply_update(710, OWNER, 1000, OUT_LONG));
        let _submits = world.wait_submits(2).await;
        world.wait_reaction(OWNER, 5710, "\u{1f44d}").await;
        let submits = world.smsc().submits();
        assert_eq!(submits.len(), 2, "the submits of the world");
        let mut payloads: Vec<u8> = Vec::new();
        let mut reference: Option<u8> = None;
        for (index, submit) in submits.iter().enumerate() {
            let fields = &submit.fields;
            assert_eq!(
                fields.destination_addr,
                Bytes::from_static(b"79991234512"),
                "the destination of part {index}"
            );
            assert_eq!(
                fields.esm_class & 0x40,
                0x40,
                "the UDH bit of esm_class in part {index}"
            );
            assert_eq!(fields.data_coding, 8, "the data_coding of part {index}");
            let (header, rest) = fields
                .short_message
                .split_first_chunk::<6>()
                .ok_or("the short_message carries no UDH header")?;
            let [udhl, iei, udh_len, part_ref, total, sequence] = header;
            assert_eq!(udhl, &0x05, "the UDHL of part {index}");
            assert_eq!(iei, &0x00, "the IEI of part {index}");
            assert_eq!(udh_len, &0x03, "the UDH length of part {index}");
            assert_eq!(total, &0x02, "the total of part {index}");
            let expected_sequence = u8::try_from(index)
                .map_err(|_error| "the part index does not fit")?
                .checked_add(1)
                .ok_or("the part sequence overflows")?;
            assert_eq!(sequence, &expected_sequence, "the sequence of part {index}");
            match reference {
                Some(known) => assert_eq!(&known, part_ref, "the reference of part {index}"),
                None => reference = Some(*part_ref),
            }
            if index == 0 {
                assert_eq!(rest.len(), 134, "the first part payload");
            }
            payloads.extend_from_slice(rest);
        }
        let expected: Vec<u8> = OUT_LONG.encode_utf16().flat_map(u16::to_be_bytes).collect();
        assert_eq!(payloads, expected, "the joined part payloads");
        assert_eq!(OUT_LONG.chars().count(), 100, "the fixture length");
        daemon.stop().await?;
        world.audit(true)?;
        Ok(())
    }

    /// Pins that the reaction of an outbound row changes only when ALL
    /// parts are delivered.
    ///
    /// The receipt for "e2e-1" alone keeps the U+1F44D reaction, a later
    /// inbound SMS proves no U+1F44C request happened yet, and the
    /// receipt for "e2e-2" brings U+1F44C.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn receipts_of_all_parts_change_the_reaction() -> Result<(), Box<dyn Error>> {
        let world = World::new(|_config| Ok(())).await?;
        let daemon = world.start().await?;
        world.sms(ANNA, LINE_A, IN_ONE)?;
        let _inbound = world.wait_text(OWNER, IN_ONE).await?;
        world
            .api()
            .push_sticky_update(reply_update(720, OWNER, 1000, OUT_LONG));
        let _submits = world.wait_submits(2).await;
        world.wait_reaction(OWNER, 5720, "\u{1f44d}").await;
        world.deliver(ANNA, LINE_A, 0x04, 1, receipt_text("e2e-1", "DELIVRD"))?;
        world.wait_deliver_resps(2).await;
        world.sms(ANNA, LINE_A, IN_TWO)?;
        let _second = world.wait_text(OWNER, IN_TWO).await?;
        let early_thumbs_up = world
            .api()
            .requests()
            .iter()
            .filter(|request| {
                request.method == "setMessageReaction"
                    && request.body.get("message_id").and_then(Value::as_i64) == Some(5720)
                    && request
                        .body
                        .pointer("/reaction/0/emoji")
                        .and_then(Value::as_str)
                        == Some("\u{1f44c}")
            })
            .count();
        assert_eq!(
            early_thumbs_up, 0,
            "the reaction changed before every part was delivered"
        );
        world.deliver(ANNA, LINE_A, 0x04, 1, receipt_text("e2e-2", "DELIVRD"))?;
        world.wait_reaction(OWNER, 5720, "\u{1f44c}").await;
        daemon.stop().await?;
        world.audit(true)?;
        Ok(())
    }

    /// Pins that a 429 of Telegram delays an inbound SMS but does not
    /// double it: the refused `sendMessage` and its retry carry the
    /// same text, and the later inbound SMS proves no further request.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn telegram_429_delays_but_does_not_double() -> Result<(), Box<dyn Error>> {
        let world = World::new(|_config| Ok(())).await?;
        let daemon = world.start().await?;
        world.api().script_sequence(
            "sendMessage",
            vec![ScriptedResponse::RetryAfter {
                retry_after: 1_u64,
                description: "Too Many Requests".to_owned(),
            }],
        );
        world.sms(ANNA, LINE_A, IN_ONE)?;
        let two_in_one = world
            .api()
            .wait_for(
                |api| {
                    api.iter()
                        .filter(|request| {
                            request.method == "sendMessage"
                                && request
                                    .body
                                    .get("text")
                                    .and_then(Value::as_str)
                                    .is_some_and(|text| text.contains(IN_ONE))
                        })
                        .count()
                        >= 2
                },
                super::support::TEST_TIMEOUT,
            )
            .await;
        assert!(
            two_in_one,
            "the two sendMessage requests with IN_ONE never arrived"
        );
        world.sms(ANNA, LINE_A, IN_TWO)?;
        let _second = world.wait_text(OWNER, IN_TWO).await?;
        let texts = world.sent_texts(OWNER);
        assert_eq!(texts.len(), 3, "the texts sent to the owner: {texts:?}");
        let refused = texts.first().ok_or("the first text")?;
        let good = texts.get(1).ok_or("the second text")?;
        let later = texts.get(2).ok_or("the third text")?;
        assert!(refused.contains(IN_ONE), "the refused text: {refused}");
        assert!(good.contains(IN_ONE), "the good text: {good}");
        assert_eq!(refused, good, "the refused and the good text");
        assert!(later.contains(IN_TWO), "the later text: {later}");
        daemon.stop().await?;
        world.audit(false)?;
        Ok(())
    }

    /// Pins that a lost answer is unknown and not sent again.
    ///
    /// The SMSC takes the SMS and closes the connection without an
    /// answer, the owner gets exactly one "Outcome unknown" notice
    /// with a button, the daemon reconnects, and the later `/sms`
    /// update proves the first SMS was submitted exactly once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dropped_answer_is_unknown_and_not_sent_again() -> Result<(), Box<dyn Error>> {
        let world = World::new(|_config| Ok(())).await?;
        let daemon = world.start().await?;
        world.smsc().queue_submit_answer(SubmitAnswer::Drop);
        world.api().push_sticky_update(command_update(
            800,
            OWNER,
            &format!("/sms {BORIS} {OUT_ONE}"),
        ));
        let _first = world.wait_submits(1).await;
        let unknown = world.wait_text(OWNER, "Outcome unknown").await?;
        let callback = unknown
            .body
            .pointer("/reply_markup/inline_keyboard/0/0/callback_data")
            .and_then(Value::as_str)
            .ok_or("the unknown notice carries no callback_data")?;
        assert!(
            !callback.is_empty(),
            "the callback_data of the unknown notice is empty"
        );
        world.wait_reaction(OWNER, 5800, "\u{1f914}").await;
        let reconnected = world
            .smsc()
            .wait_for(
                |server| server.bind_count() >= 2,
                super::support::TEST_TIMEOUT,
            )
            .await;
        assert!(reconnected, "the daemon never connected again");
        world.api().push_sticky_update(command_update(
            801,
            OWNER,
            &format!("/sms {BORIS} {OUT_TWO}"),
        ));
        let all = world.wait_submits(2).await;
        assert_eq!(
            all,
            vec![
                (BORIS.trim_start_matches('+').to_owned(), OUT_ONE.to_owned()),
                (BORIS.trim_start_matches('+').to_owned(), OUT_TWO.to_owned()),
            ],
            "the submits of the world"
        );
        let texts = world.sent_texts(OWNER);
        let unknown_count = texts
            .iter()
            .filter(|text| text.contains("Outcome unknown"))
            .count();
        assert_eq!(
            unknown_count, 1,
            "the unknown notices sent to the owner: {unknown_count}"
        );
        daemon.stop().await?;
        world.audit(true)?;
        Ok(())
    }

    /// Pins that a stop during a submit is unknown and never sent again.
    ///
    /// The SMSC holds the answer, the stop ends Ok although it never
    /// comes, the restart shows the unknown notice and the submit of
    /// `OUT_ONE` stays single over both runs.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stop_during_a_submit_is_never_sent_again() -> Result<(), Box<dyn Error>> {
        let world = World::new(|_config| Ok(())).await?;
        let daemon = world.start().await?;
        world.smsc().queue_submit_answer(SubmitAnswer::Hold);
        world.api().push_sticky_update(command_update(
            820,
            OWNER,
            &format!("/sms {BORIS} {OUT_ONE}"),
        ));
        let _first = world.wait_submits(1).await;
        daemon.stop().await?;
        let second = world.start().await?;
        let _notice = world.wait_text(OWNER, "Outcome unknown").await?;
        world.sms(ANNA, LINE_A, IN_ONE)?;
        let _inbound = world.wait_text(OWNER, IN_ONE).await?;
        world.api().push_sticky_update(command_update(
            821,
            OWNER,
            &format!("/sms {BORIS} {OUT_TWO}"),
        ));
        let all = world.wait_submits(2).await;
        assert_eq!(
            all,
            vec![
                (BORIS.trim_start_matches('+').to_owned(), OUT_ONE.to_owned()),
                (BORIS.trim_start_matches('+').to_owned(), OUT_TWO.to_owned()),
            ],
            "the submits of the world"
        );
        let texts = world.sent_texts(OWNER);
        let unknown_count = texts
            .iter()
            .filter(|text| text.contains("Outcome unknown"))
            .count();
        assert_eq!(
            unknown_count, 1,
            "the unknown notices sent to the owner: {unknown_count}"
        );
        second.stop().await?;
        world.audit(true)?;
        Ok(())
    }

    /// Pins that the Retry button sends once, also after a restart.
    ///
    /// The dropped answer shows the unknown notice, the restart keeps
    /// the single submit, one press of the button sends the second
    /// submit and the second press sends nothing more.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn retry_after_a_restart_sends_once() -> Result<(), Box<dyn Error>> {
        let world = World::new(|_config| Ok(())).await?;
        let first = world.start().await?;
        world.smsc().queue_submit_answer(SubmitAnswer::Drop);
        world.api().push_sticky_update(command_update(
            810,
            OWNER,
            &format!("/sms {BORIS} {OUT_ONE}"),
        ));
        let notice = world.wait_text(OWNER, "Outcome unknown").await?;
        let data = notice
            .body
            .pointer("/reply_markup/inline_keyboard/0/0/callback_data")
            .and_then(Value::as_str)
            .ok_or("the unknown notice carries no callback_data")?;
        first.stop().await?;
        let second = world.start().await?;
        world.sms(ANNA, LINE_A, IN_ONE)?;
        let _inbound = world.wait_text(OWNER, IN_ONE).await?;
        let after_restart = world.submits();
        assert_eq!(
            after_restart.len(),
            1,
            "the submits after the restart: {}",
            after_restart.len()
        );
        world
            .api()
            .push_sticky_update(callback_update(811, OWNER, 1000, data));
        let retried = world.wait_submits(2).await;
        assert_eq!(
            retried,
            vec![
                (BORIS.trim_start_matches('+').to_owned(), OUT_ONE.to_owned()),
                (BORIS.trim_start_matches('+').to_owned(), OUT_ONE.to_owned()),
            ],
            "the submits after the retry"
        );
        world
            .api()
            .push_sticky_update(callback_update(812, OWNER, 1000, data));
        let answered = world
            .api()
            .wait_for(
                |requests| {
                    requests
                        .iter()
                        .filter(|request| request.method == "answerCallbackQuery")
                        .count()
                        >= 2
                },
                super::support::TEST_TIMEOUT,
            )
            .await;
        assert!(answered, "the second press was never answered");
        world.api().push_sticky_update(command_update(
            813,
            OWNER,
            &format!("/sms {BORIS} {OUT_TWO}"),
        ));
        let all = world.wait_submits(3).await;
        assert_eq!(
            all,
            vec![
                (BORIS.trim_start_matches('+').to_owned(), OUT_ONE.to_owned()),
                (BORIS.trim_start_matches('+').to_owned(), OUT_ONE.to_owned()),
                (BORIS.trim_start_matches('+').to_owned(), OUT_TWO.to_owned()),
            ],
            "the submits of the world"
        );
        second.stop().await?;
        world.audit(true)?;
        Ok(())
    }

    /// Pins that the `submit_sm` destination is the digits of the number
    /// the owner requested, never a value the test invents: the `/sms`
    /// to `ANNA` records exactly `ANNA`'s digits and `IN_ONE` as text.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_submit_destination_is_the_requested_number() -> Result<(), Box<dyn Error>> {
        let world = World::new(|_config| Ok(())).await?;
        let daemon = world.start().await?;
        world.api().push_sticky_update(command_update(
            820,
            OWNER,
            &format!("/sms {ANNA} {IN_ONE}"),
        ));
        let submits = world.wait_submits(1).await;
        assert_eq!(
            submits,
            vec![(ANNA.trim_start_matches('+').to_owned(), IN_ONE.to_owned())],
            "the submits of the world"
        );
        daemon.stop().await?;
        world.audit(true)?;
        Ok(())
    }

    /// Pins that two lines and two users never cross.
    ///
    /// The SMS to line A reaches the owner chat, the SMS to line B
    /// reaches the forum of the second user, and every `sendMessage` of
    /// the world carries the text and the chat of its own line, exactly
    /// once each.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn two_lines_two_users_never_cross() -> Result<(), Box<dyn Error>> {
        let world = World::new(add_work_line).await?;
        let daemon = world.start().await?;
        world.sms(ANNA, LINE_A, IN_ONE)?;
        world.sms(BORIS, LINE_B, IN_TWO)?;
        let _personal = world.wait_text(OWNER, IN_ONE).await?;
        let work = world.wait_text(FORUM, IN_TWO).await?;
        assert!(
            work.body.get("message_thread_id").is_some(),
            "the forum delivery carries no message_thread_id: {:?}",
            work.body
        );
        let mut owner_count = 0_usize;
        let mut forum_count = 0_usize;
        for request in world.api().requests() {
            if request.method != "sendMessage" {
                continue;
            }
            let text = request
                .body
                .get("text")
                .and_then(Value::as_str)
                .ok_or("a sendMessage carries no text")?;
            let chat = request_chat_id(&request).ok_or("a sendMessage carries no chat id")?;
            if text.contains(IN_ONE) {
                assert_eq!(chat, OWNER, "the chat of the IN_ONE text: {chat}");
                owner_count += 1;
            }
            if text.contains(IN_TWO) {
                assert_eq!(chat, FORUM, "the chat of the IN_TWO text: {chat}");
                forum_count += 1;
            }
        }
        assert_eq!(owner_count, 1, "the IN_ONE texts sent to the owner");
        assert_eq!(forum_count, 1, "the IN_TWO texts sent to the forum");
        daemon.stop().await?;
        world.audit(false)?;
        Ok(())
    }

    /// Pins that two users answer their own correspondents and a stranger
    /// to the forum is refused.
    ///
    /// The reply of SECOND to the forum message of BORIS submits `OUT_TWO`
    /// to BORIS, the reply of OWNER to the private message of ANNA submits
    /// `OUT_ONE` to ANNA, and the `/sms` of OWNER into the forum of SECOND
    /// with CLARA and `OUT_CROSS` is refused: the later command proves no
    /// submit carries `OUT_CROSS` or CLARA, and no forum text carries them.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn each_answer_goes_to_its_own_correspondent() -> Result<(), Box<dyn Error>> {
        let world = World::new(add_work_line).await?;
        let daemon = world.start().await?;
        world.sms(ANNA, LINE_A, IN_ONE)?;
        let _inbound = world.wait_text(OWNER, IN_ONE).await?;
        world.sms(BORIS, LINE_B, IN_TWO)?;
        let work = world.wait_text(FORUM, IN_TWO).await?;
        let thread = work
            .body
            .get("message_thread_id")
            .and_then(Value::as_i64)
            .ok_or("the forum delivery carries no message_thread_id")?;
        world
            .api()
            .push_sticky_update(topic_update(830, SECOND, thread, thread, OUT_TWO));
        let _first = world.wait_submits(1).await;
        world
            .api()
            .push_sticky_update(reply_update(831, OWNER, 1000, OUT_ONE));
        let two = world.wait_submits(2).await;
        assert_eq!(
            two,
            vec![
                ("79997654321".to_owned(), OUT_TWO.to_owned()),
                ("79991234512".to_owned(), OUT_ONE.to_owned()),
            ],
            "the submits of the world"
        );
        world.api().push_sticky_update(topic_update(
            832,
            OWNER,
            thread,
            thread,
            &format!("/sms {CLARA} {OUT_CROSS}"),
        ));
        world.api().push_sticky_update(command_update(
            833,
            OWNER,
            &format!("/sms {BORIS} {OUT_ONE}"),
        ));
        let all = world.wait_submits(3).await;
        assert_eq!(
            all,
            vec![
                ("79997654321".to_owned(), OUT_TWO.to_owned()),
                ("79991234512".to_owned(), OUT_ONE.to_owned()),
                ("79997654321".to_owned(), OUT_ONE.to_owned()),
            ],
            "the submits of the world"
        );
        let forum_texts = world.sent_texts(FORUM);
        for text in &forum_texts {
            assert!(
                !text.contains(OUT_CROSS),
                "the refused text leaked into the forum: {text}"
            );
            assert!(
                !text.contains(CLARA),
                "the refused destination leaked into the forum: {text}"
            );
        }
        daemon.stop().await?;
        world.audit(true)?;
        Ok(())
    }

    /// Pins two SIMs of one gateway the way the real one is set up: an SMS
    /// names the port of its SIM, an answer carries the prefix of the same
    /// SIM, and an SMS that names no known port reaches nobody.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn two_ports_are_kept_apart_both_ways() -> Result<(), Box<dyn Error>> {
        let world = World::new(two_ports).await?;
        let daemon = world.start().await?;
        world.sms(CLARA, "", OUT_CROSS)?;
        world.sms(CLARA, "2", OUT_CROSS)?;
        world.sms(ANNA, "0", IN_ONE)?;
        let _inbound = world.wait_text(OWNER, IN_ONE).await?;
        world.sms(BORIS, "1", IN_TWO)?;
        let work = world.wait_text(FORUM, IN_TWO).await?;
        let thread = work
            .body
            .get("message_thread_id")
            .and_then(Value::as_i64)
            .ok_or("the forum delivery carries no message_thread_id")?;
        world
            .api()
            .push_sticky_update(topic_update(840, SECOND, thread, thread, OUT_TWO));
        let _first = world.wait_submits(1).await;
        world.api().push_sticky_update(command_update(
            841,
            OWNER,
            &format!("/sms {ANNA} {OUT_ONE}"),
        ));
        assert_eq!(
            world.wait_submits(2).await,
            vec![
                ("0000179997654321".to_owned(), OUT_TWO.to_owned()),
                ("0000079991234512".to_owned(), OUT_ONE.to_owned()),
            ],
            "each answer leaves from the SIM of its line"
        );
        for chat in [OWNER, FORUM] {
            for text in world.sent_texts(chat) {
                assert!(!text.contains(OUT_CROSS), "an unknown port reached {chat}");
            }
        }
        daemon.stop().await?;
        world.audit(true)?;
        Ok(())
    }

    /// Pins that three parts over two reconnects arrive once.
    ///
    /// The duplicated part 1 does not duplicate the joined text, and
    /// the owner gets exactly two texts, the first ending with
    /// `IN_LONG` and carrying no "segments missing" notice.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn three_parts_over_reconnects_arrive_once() -> Result<(), Box<dyn Error>> {
        let world = World::new(|_config| Ok(())).await?;
        let daemon = world.start().await?;
        world.deliver(ANNA, LINE_A, 0x40, 8, long_part(2))?;
        world.wait_deliver_resps(1).await;
        world.reconnect().await;
        world.deliver(ANNA, LINE_A, 0x40, 8, long_part(1))?;
        world.wait_deliver_resps(2).await;
        world.deliver(ANNA, LINE_A, 0x40, 8, long_part(1))?;
        world.wait_deliver_resps(3).await;
        world.reconnect().await;
        world.deliver(ANNA, LINE_A, 0x40, 8, long_part(3))?;
        let joined = world.wait_text(OWNER, IN_LONG).await?;
        let joined_text = joined
            .body
            .get("text")
            .and_then(Value::as_str)
            .ok_or("the joined sendMessage carries no text")?;
        assert!(
            joined_text.ends_with(IN_LONG),
            "the joined text: {joined_text}"
        );
        assert!(
            !joined_text.contains("segments missing"),
            "no missing notice: {joined_text}"
        );
        world.sms(ANNA, LINE_A, IN_TWO)?;
        let _second = world.wait_text(OWNER, IN_TWO).await?;
        let texts = world.sent_texts(OWNER);
        assert_eq!(texts.len(), 2, "the texts sent to the owner: {texts:?}");
        let first = texts.first().ok_or("the owner got no text")?;
        assert!(first.ends_with(IN_LONG), "the first text: {first}");
        assert!(
            !first.contains("segments missing"),
            "no missing notice: {first}"
        );
        assert_eq!(IN_LONG.chars().count(), 150, "the fixture length");
        daemon.stop().await?;
        world.audit(false)?;
        Ok(())
    }

    /// Pins that a stranger in the forum stops the delivery of line B.
    ///
    /// The stranger joins, the bot cannot ban it (no rights), the forum
    /// destination pauses with one "Delivery paused" notice and the
    /// inbound SMS is stored instead of delivered. The later SMS on line
    /// A proves the stored one never went out. When the stranger leaves,
    /// the held SMS reaches the forum exactly once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stranger_in_the_forum_stops_the_delivery() -> Result<(), Box<dyn Error>> {
        let world = World::new(add_work_line).await?;
        let daemon = world.start().await?;
        world.api().script_response(
            "banChatMember",
            ScriptedResponse::BadRequest {
                description: "not enough rights".to_owned(),
            },
        );
        world.api().set_member_count(FORUM, 3);
        world
            .api()
            .push_sticky_update(member_update(840, "left", "member"));
        let banned = world
            .api()
            .wait_for(
                |requests| {
                    requests.iter().any(|request| {
                        request.method == "banChatMember"
                            && request.body.get("user_id").and_then(Value::as_i64) == Some(STRANGER)
                    })
                },
                super::support::TEST_TIMEOUT,
            )
            .await;
        assert!(banned, "the banChatMember for STRANGER never arrived");
        let _paused = world.wait_text(FORUM, "Delivery paused").await?;
        world.sms(ANNA, LINE_B, IN_ONE)?;
        world.wait_deliver_resps(1).await;
        world.sms(BORIS, LINE_A, IN_TWO)?;
        let _later = world.wait_text(OWNER, IN_TWO).await?;
        let paused_texts = world.sent_texts(FORUM);
        for text in &paused_texts {
            assert!(
                !text.contains(IN_ONE),
                "IN_ONE went out while the forum was paused: {text}"
            );
        }
        world.api().set_member_count(FORUM, 2);
        world
            .api()
            .push_sticky_update(member_update(841, "member", "left"));
        let _resumed = world.wait_text(FORUM, IN_ONE).await?;
        let resumed_texts = world.sent_texts(FORUM);
        let delivered = resumed_texts
            .iter()
            .filter(|text| text.contains(IN_ONE))
            .count();
        assert_eq!(
            delivered, 1,
            "the texts of the forum after the resume: {resumed_texts:?}"
        );
        daemon.stop().await?;
        world.audit(false)?;
        Ok(())
    }

    /// Pins that the audit of a world reads only the data dir of that
    /// world: a fixture value written into the data dir of one world
    /// leaks into its own audit and not into the audit of the other.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn audit_ignores_the_data_dir_of_another_world() -> Result<(), Box<dyn Error>> {
        let world = World::new(|_config| Ok(())).await?;
        let daemon = world.start().await?;
        daemon.stop().await?;
        fs::write(world.config().instance.data_dir.join("foreign.txt"), IN_TWO)?;
        let second = World::new(|_config| Ok(())).await?;
        let second_daemon = second.start().await?;
        second_daemon.stop().await?;
        assert_eq!(
            world.audit(false).err().map(|error| error.to_string()),
            Some(format!(
                "{} leaked: [\"IN_TWO\"]",
                world
                    .config()
                    .instance
                    .data_dir
                    .join("foreign.txt")
                    .display()
            )),
            "the foreign IN_TWO leaks into the first world"
        );
        second.audit(false)?;
        Ok(())
    }

    /// Pins that the audit of a world whose data dir is gone reports
    /// "the data dir has no file" instead of the raw OS error.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn audit_reports_a_missing_data_dir() -> Result<(), Box<dyn Error>> {
        let world = World::new(|_config| Ok(())).await?;
        let daemon = world.start().await?;
        daemon.stop().await?;
        fs::remove_dir_all(world.config().instance.data_dir.clone())?;
        assert_eq!(
            world.audit(false).err().map(|error| error.to_string()),
            Some("the data dir has no file".to_owned()),
            "the missing data dir"
        );
        Ok(())
    }

    /// Pins that `check_log` names each wrong log state on bytes the
    /// test gives it: an empty buffer, a missing `sms_` event when
    /// `sent`, a leaked fixture value, and a clean log.
    #[test]
    fn the_log_check_names_what_is_wrong() {
        assert_eq!(
            check_log(b"", false).err().map(|error| error.to_string()),
            Some("the log buffer is empty".to_owned()),
            "the empty buffer"
        );
        assert_eq!(
            check_log(b"started", true)
                .err()
                .map(|error| error.to_string()),
            Some("the log has no sms_ event".to_owned()),
            "the missing sms_ event"
        );
        assert_eq!(
            check_log(b"started 89991234512", false)
                .err()
                .map(|error| error.to_string()),
            Some("the log leaked: [\"ANNA\"]".to_owned()),
            "the leaked fixture"
        );
        assert_eq!(
            check_log(b"sms_submit_result", true)
                .err()
                .map(|error| error.to_string()),
            None,
            "the clean log"
        );
    }

    /// Pins that `find` reports the fixture names hidden in a haystack
    /// (a number in national form, a text in UTF-16BE) and nothing in a
    /// haystack without fixtures.
    #[test]
    fn audit_finds_a_leak() {
        let mut haystack = b"prefix".to_vec();
        haystack.extend_from_slice(b"89991234512");
        haystack.extend(IN_ONE.encode_utf16().flat_map(u16::to_be_bytes));
        haystack.extend_from_slice(b"suffix");
        assert_eq!(find(&haystack), vec!["ANNA", "IN_ONE"]);
        assert_eq!(find(b"nothing to see here"), Vec::<&str>::new());
    }

    /// Pins that `find` reports the storage key secret hidden in a
    /// haystack and nothing in a haystack without fixtures.
    #[test]
    fn audit_finds_the_storage_key_leak() {
        let mut haystack = b"keyring ".to_vec();
        haystack.extend_from_slice(STORAGE_KEYS.as_bytes());
        haystack.extend_from_slice(b" end");
        assert_eq!(find(&haystack), vec!["STORAGE_KEYS"]);
        assert_eq!(find(b"nothing to see here"), Vec::<&str>::new());
    }

    /// Pins that with `pii = hashed` the audit log shows `h:` followed by
    /// exactly 8 hex digits on an `sms_` line: no mask and no number, but
    /// the blind hash.
    ///
    /// The hashed mode is global for the process, so this test looks only
    /// at the presence of the hash, not at the absence of masks.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn hashed_mode_shows_neither_mask_nor_number() -> Result<(), Box<dyn Error>> {
        let world = World::new(|config| {
            config.logging.pii = PiiMode::Hashed;
            Ok(())
        })
        .await?;
        let daemon = world.start().await?;
        world.sms(ANNA, LINE_A, IN_ONE)?;
        let _inbound = world.wait_text(OWNER, IN_ONE).await?;
        world
            .api()
            .push_sticky_update(reply_update(850, OWNER, 1000, OUT_ONE));
        let _submits = world.wait_submits(1).await;
        world.wait_reaction(OWNER, 5850, "\u{1f44d}").await;
        daemon.stop().await?;
        world.audit(true)?;
        assert!(
            hashed_line_present(),
            "no sms_ log line carries h: with 8 hex digits"
        );
        Ok(())
    }

    /// Whether any line of the log buffer contains `sms_` and `h:`
    /// followed by exactly 8 lower-case hex characters.
    fn hashed_line_present() -> bool {
        logs_text().lines().any(line_has_hash)
    }

    /// Whether `line` contains `sms_` and `h:` followed by exactly 8
    /// lower-case hex characters.
    fn line_has_hash(line: &str) -> bool {
        line.contains("sms_") && line.split("h:").skip(1).any(hex_hash)
    }

    /// Whether `segment` starts with exactly 8 lower-case hex characters
    /// followed by a non-hex character or the end.
    fn hex_hash(segment: &str) -> bool {
        let mut count = 0_usize;
        for byte in segment.bytes() {
            if byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte) {
                count = count.saturating_add(1);
                if count > 8 {
                    return false;
                }
            } else {
                return count == 8;
            }
        }
        count == 8
    }

    /// Pins that a line with `sms_` but no `h:` does not pass the hash
    /// check, and a line with `h:` followed by 8 lower-case hex digits
    /// does.
    #[test]
    fn line_hash_check_needs_h_prefix() {
        assert!(!line_has_hash(
            "1766908800123 sms_inbound from=+79991234512"
        ));
        assert!(!line_has_hash("12345678 sms_inbound"));
        assert!(line_has_hash("sms_inbound h:12345678"));
    }

    /// Pins that `hex_hash` accepts exactly 8 lower-case hex digits and
    /// rejects upper-case digits, runs longer than 8, and runs shorter
    /// than 8.
    #[test]
    fn hex_hash_pins_exactly_eight_lower_hex() {
        assert!(hex_hash("12345678"));
        assert!(hex_hash("abcdef01"));
        assert!(!hex_hash("DEADBEEF"));
        assert!(!hex_hash("0123456789abcdef"));
        assert!(!hex_hash("1234567"));
        assert!(!hex_hash(""));
    }

    /// Pins that `logs()` installs the global default and the buffer
    /// carries every event written after it, so `World::audit` can read
    /// the world's own log.
    #[test]
    fn logs_capture_the_events_of_the_world() -> Result<(), Box<dyn Error>> {
        let before = logs().bytes().len();
        tracing::info!(event = "audit_probe", "audit probe");
        let after = logs().bytes();
        assert!(
            after.len() > before,
            "the buffer did not grow: {before} -> {}",
            after.len()
        );
        let tail = after.get(before..).ok_or("the buffer shrank")?;
        assert!(
            tail.windows(b"audit probe".len())
                .any(|window| window == b"audit probe"),
            "the probe message is missing: {}",
            String::from_utf8_lossy(tail)
        );
        assert!(
            tail.windows(b"audit_probe".len())
                .any(|window| window == b"audit_probe"),
            "the probe event field is missing: {}",
            String::from_utf8_lossy(tail)
        );
        Ok(())
    }
}
