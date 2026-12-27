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

    use dsgw_core::InterfaceVersion;
    use dsgw_smpp_codec::{CommandId, CommandStatus, KnownCommand, KnownStatus};

    use super::support::{ANNA, IN_ONE, IN_TWO, LINE_A, OWNER, World};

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
        })
        .await?;
        let daemon = world.start().await?;
        let _data_dir = world.dir().path();
        world.sms(ANNA, LINE_A, IN_ONE);
        let first = world.wait_text(OWNER, IN_ONE).await?;
        let first_text = first
            .body
            .get("text")
            .and_then(serde_json::Value::as_str)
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
                            command.header.command_id == CommandId::Known(KnownCommand::DeliverSm)
                                && command.header.command_status
                                    == CommandStatus::Known(KnownStatus::EsmeRok)
                        })
                    })
                },
                super::support::TEST_TIMEOUT,
            )
            .await;
        assert!(resp_ok, "the deliver_sm_resp with status OK never arrived");
        world.sms(ANNA, LINE_A, IN_TWO);
        let second = world.wait_text(OWNER, IN_TWO).await?;
        let second_text = second
            .body
            .get("text")
            .and_then(serde_json::Value::as_str)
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
        Ok(())
    }
}
