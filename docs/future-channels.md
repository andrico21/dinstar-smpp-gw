# Future channels

Nothing of this is built. The program has two seams where it could be added.

- `DeviceTransport` stands between the rules and the device: send an SMS, receive events, report the state. SMPP is the only real implementation, the tests have a fake one.
- `Messenger` stands between the rules and the chat: deliver, react, reply. Telegram is the only real implementation.

| Channel | Seam | Open questions |
| --- | --- | --- |
| WhatsApp Cloud API | `Messenger` | needs a public webhook with a signature check; free texts only within 24 hours after the user wrote; otherwise templates |
| E-mail | `Messenger` | SMTP out, IMAP in; how a reply is tied to its sender safely |
| Webhook | `Messenger` | calls a URL of the operator for every inbound SMS; a signature, and what happens while the URL does not answer |
| REST API | an entrance beside the Telegram poller | authentication, rate limits, idempotent requests |
| SIP MESSAGE (RFC 3428) | `DeviceTransport` | unverified whether the gateway supports it |
| OpenTelemetry | a second `tracing` layer | the same masking rules must hold |

The config already leaves room: a SIM names its channel in `[sim.<name>.telegram]`, so another channel becomes another block beside it. Today every other block is an error.

Each new channel must keep two rules: an outbound SMS is stored before it is sent, and an unclear outcome is never sent again by itself.
