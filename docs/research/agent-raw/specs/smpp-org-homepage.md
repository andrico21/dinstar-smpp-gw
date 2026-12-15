# SMPP.org - Homepage

**SMPP (Short Message Peer-to-Peer Protocol)** is an open, industry-standard protocol designed for SMS messaging between External Short Message Entities (ESME), Routing Entities (RE), and Message Centers (MC).

## Available Specifications

- **SMPP v3.3** (1997): Original public version
- **SMPP v3.4** (Oct 1999): Updated version - most widely deployed
- **SMPP v5.0** (2003): Latest version with new features

## Key Resources

- Delivery receipts / DLRs support
- Error codes (command_status values)
- Protocol Implementation Conformance Statement (PICS)
- Implementation guide for GSM/UMTS

## Session Types

1. **Transmitter (TX)**: Send SMS messages (Mobile Terminated - MT)
2. **Receiver (RX)**: Receive SMS messages  
3. **Transceiver (TRX)**: Combined TX + RX (not in v3.3)

## Technical Port Assignment

- **Standard**: TCP port 2775 (assigned by IANA)
- **TLS/SSL**: Often port 3550 (commonly used but not standard)
- **Other**: Operators frequently use alternative ports

## Typical Applications

- Marketing SMS
- Appointment reminders
- Two-factor authentication / OTP
- Voicemail alerts
- Information services
- Location-based services
- Telemetry
- Security/alarms

## Key PDU Operations

- `bind_transmitter` / `bind_receiver` / `bind_transceiver`: Establish session
- `submit_sm`: Send SMS message
- `deliver_sm`: Deliver SMS message (MT or receipt)
- `query_sm`: Query message status
- `cancel_sm`: Cancel pending message
- `replace_sm`: Replace pending message
- `enquire_link`: Keep-alive check
- `outbind`: MC-initiated session request (v3.4+)
- `alert_notification`: Notify ESME that subscriber is available (v3.4+)
- `broadcast_sm`: Cell broadcast (v5.0+)
- `data_sm`: Data message operation
- `generic_nack`: Acknowledge malformed PDU

## Delivery Receipt Format

Delivery receipts include:
- **message_state** TLV: SCHEDULED, ENROUTE, DELIVERED, EXPIRED, DELETED, UNDELIVERABLE
- **network_error_code** TLV: Error details
- **receipted_message_id** TLV: Original message ID

## Data Coding Schemes

- 0x00: Default alphabet (GSM 7-bit)
- 0x01: IA5 / ASCII
- 0x02: Octet unspecified
- 0x03: Latin 1 (ISO-8859-1)
- 0x04: Cyrillic (ISO-8859-5)
- 0x05: Kanji (ISO-2022-JP)
- 0x06: Hiragana (ISO-2022-JP)
- 0x07: Katakana (ISO-2022-JP)
- 0x08: Kanji (ISO-2022-JP)
- 0x0E: Simplified Chinese (ISO-2022-CN)
- 0x0F: Simplified Chinese (GBK)
- 0x10: UTF-16
- 0x14: Cyrillic (Windows-1251)
- 0x15: Arabic (Windows-1256)
- 0x16: Simplified Chinese (Windows-936)
- 0x17: Korean (Windows-949)
- 0x18: Simplified Chinese (UTF-8)
- 0x19: Japanese (UTF-8)
- 0x1A: Korean (UTF-8)
- 0x1B: UTF-8
- 0x1C: Japanese (UTF-7)
- 0x1D: UTF-7
- 0x20: Simplified Chinese (GB2312)

## Message Size Limits

- **short_message field**: Maximum 254 octets (after encoding)
- **message_payload TLV** (v3.4+): Up to 64 KB
- For long messages: Use UDH (User Data Header) with concatenation

## Concatenation (Long Messages)

Using User Data Header (UDH):
- **IEI 0x00** (Concatenation 8-bit): For messages up to 255 parts
  - Header: 0x00, Length, Reference, Total Parts, Current Part
- **IEI 0x08** (Concatenation 16-bit): For messages requiring 16-bit reference
  - Used for high-volume messaging scenarios

## TLS / Security

- SMPP v5.0 includes security guidance
- TLS/SSL commonly used on non-standard ports (typically 3550)
- VPN tunneling also common
- No built-in encryption in standard SMPP - relies on transport layer security

---

*Source: https://smpp.org/ (Last verified Dec 2026)*
