# SMPP Gateway & SMS Specifications — Fact Sheet
*Generated Dec 15, 2026 for Rust SMPP implementation*

---

## PART 1: SMPP PROTOCOL SPECIFICATIONS (DOWNLOADED ✓)

### SMPP v3.3 (1997)
- **File**: `SMPP_v3_3.pdf` (373 KB, 10 pages)
- **Status**: Original public spec, oldest actively supported version
- **Session types**: TX (Transmitter), RX (Receiver) only — NO Transceiver (TRX)
- **Key limitation**: No TRX (combined TX+RX) mode
- **Delivery receipts**: Supported via deliver_sm
- **Data Coding**: Limited DCS support
- **Message payload**: short_message field only, ~254 octets max

### SMPP v3.4 Issue 1.2 (Oct 12, 1999)
- **File**: `SMPP_v3_4_Issue1_2.pdf` (1.2 MB, 10 pages — appears to be index/guide)
- **Status**: Most widely deployed version in production
- **Session types**: TX, RX, **TRX (NEW)** — transceiver mode
- **Key additions**:
  - Transceiver (TRX) session type
  - `outbind` operation (MC-to-ESME initiated session)
  - `alert_notification` operation
  - Enhanced delivery receipt support
  - Optional parameters / TLVs (optional part of PDU)
  - `replace_sm` operation for message replacement
  - Better error codes
- **interface_version**: 0x34 (for v3.4)
- **Delivery receipts**: 
  - Registered delivery flags (bits 0-1)
  - Intermediate notification flag (bit 4)
  - esm_class bits 2 & 5 indicate MC receipt and intermediate notification
- **TLVs**: Much richer optional parameter support
- **Message payload TLV**: Can carry large data (up to 64 KB)
- **short_message field**: Still limited to 254 octets
- **Flow control**: Window-based (parameter: `window_size` in bind)

### SMPP v5.0 (2003)
- **File**: `SMPP_v5.pdf` (1.1 MB, 263 pages)
- **Status**: Latest/final specification version
- **Session types**: TX, RX, TRX (enhanced)
- **Major new features**:
  - **Cell Broadcast (CB)** operations: `broadcast_sm`, `query_broadcast_sm`, `cancel_broadcast_sm`
  - **Congestion state TLV** (new): 0x0409, integer 0-100 for flow control
    - Values: 0=Idle, 50=Load, 80-90=Optimum, 100=Congested
    - Better flow control than fixed windowing
  - **New registered delivery mode**: Bit 1=1, Bit 0=1 means "success delivery only" (v5.0 only)
  - **Enhanced network_error_code TLV**: Classify more error types
  - **ussd_service_op TLV**: Support for USSD over SMPP
  - **billing_identification TLV**: Pass-through billing info
  - **Number portability TLVs**: dest_addr_np_country, dest_addr_np_information, dest_addr_np_resolution
  - **Routing info TLVs**: source_network_id, source_node_id, dest_network_id, dest_node_id
  - **alert_on_message_delivery TLV**: Enhanced CDMA support
  - **Additional error codes**: ESME_RSERTYPDENIED (259), ESME_RSERTYPUNAUTH (256), ESME_RSERTYPUNAVAIL (258), ESME_RPROHIBITED (257)
- **interface_version**: 0x50 (for v5.0)
- **Flow control**: Windowing + congestion_state TLV recommended
- **PDU sizes**: Larger message_payload support (up to 64 KB for data_sm)
- **Security section**: Guidance on TLS/SSL usage (not built into protocol, transport layer)
- **Sequence number**: 32-bit, must be non-zero to match requests/responses
- **Max PDU size**: Not strictly mandated; practical limit ~64 KB for message_payload

---

## PART 2: 3GPP/ETSI SMS SPECIFICATIONS (STATUS)

### 3GPP TS 23.038 — Alphabets & Language-Specific Info
- **Full title**: "Alphabets and language-single shift and locking shift; The GSM alphabet; Default alphabet"
- **Scope**: GSM 7-bit default alphabet encoding, extended alphabet table, national language single shift (IEI 0x24), national language locking shift (IEI 0x25)
- **Status**: DOWNLOADED (reference) / INCOMPLETE (full PDF)
- **Key for SMPP**: 
  - GSM 7-bit encoding rules (DCS 0x00)
  - Packing/unpacking algorithms
  - Extension table (prefix 0x1B for special chars like €, $, £)
  - Language-specific single/locking shift tables

### 3GPP TS 23.040 — SMS Technical Realization
- **Full title**: "Technical realization of the Short Message Service"
- **Scope**: SMS PDU format, TP-layer (Transport Protocol), TP-UDH (User Data Header), concatenation IEIs (0x00, 0x08), TP-DCS (Data Coding Scheme), TP-MR (Message Reference)
- **Status**: REFERENCED / INCOMPLETE (full PDF)
- **Key for SMPP**:
  - Mapping between SMPP and SMS TP-layer concepts
  - UDH Information Element Identifiers (IEI):
    - 0x00: Concatenation 8-bit (8-bit reference number, up to 255 parts)
    - 0x08: Concatenation 16-bit (16-bit reference number, for high-volume)
    - 0x24: National language single shift
    - 0x25: National language locking shift
  - SMS size calculation (160 chars for GSM 7-bit, 70 for UCS-2)
  - UDH header format and length encoding

### 3GPP TS 24.341 — SMS over IP / SIP MESSAGE (v3+)
- **Scope**: SIP MESSAGE method for SMS, interworking with SMPP/SMSC
- **Status**: REFERENCED / INCOMPLETE
- **Relevance**: Lower priority for initial SMPP gw; relevant for future multi-protocol bridge

### 3GPP TS 23.042 — SMS Compression (optional)
- **Scope**: Compression algorithms for SMS content
- **Status**: REFERENCED / INCOMPLETE
- **Relevance**: Optional feature; most gateways do not use

---

## PART 3: KEY FACTS FOR RUST IMPLEMENTATION

### SMPP v3.4 vs v5.0 (What to implement first)

| Feature | v3.4 | v5.0 | Recommendation |
|---------|------|------|---|
| Transceiver (TRX) | ✓ | ✓ | Implement for ESME client & SMSC server |
| Outbind | ✓ | ✓ | Implement for server-initiated binds (Dinstar) |
| Alert Notification | ✓ | ✓ | Implement for subscriber availability |
| Broadcast SM | ✗ | ✓ | v5.0 feature; skip for MVP |
| Congestion State TLV | ✗ | ✓ | v5.0 feature; implement for flow control |
| Delivery receipts | ✓ | ✓ | Mandatory; support both message_state TLV & short_message text |
| message_payload TLV | ✓ | ✓ | Support for large messages (up to 64 KB) |
| TLS/Security | Noted | Yes | Implement via rustls or tokio-native-tls on port 3550 |
| interface_version | 0x34 | 0x50 | Support both; negotiate during bind |
| Sequence number | 32-bit | 32-bit | Must be non-zero; match request seq in response seq |
| short_message max | 254 octets | 254 octets | Hard limit per spec |
| Window size | Yes | Yes | Default guidance: 10-50 PDUs; tunable |
| Enquire_link | Yes | Yes | Mandatory keep-alive; spec suggests every 30-60 seconds |

**Decision**: Start with v3.4 compatibility (most deployments), support v5.0 features incrementally.

### PDU Structure (All Versions)
```
PDU Header (16 octets):
  - Length (4 bytes): total PDU size
  - Command ID (4 bytes): operation type (0x00000001-0x000102FF, 0x80000000+)
  - Command Status (4 bytes): error code (0=success, >0=error)
  - Sequence Number (4 bytes): non-zero, matches req→resp

PDU Body (variable):
  - Mandatory fields (operation-specific)
  - Optional parameters / TLVs (tag-length-value triplets)

Optional Params (TLV format):
  - Tag (2 bytes): parameter identifier
  - Length (2 bytes): value length
  - Value (variable): parameter data
```

### Key Bind Operations
- **bind_transmitter** (CMD 0x00000002): ESME→MC, send SMS only
- **bind_receiver** (CMD 0x00000001): ESME→MC, receive SMS only
- **bind_transceiver** (CMD 0x00000009): ESME→MC, send & receive [v3.4+]
- **outbind** (CMD 0x0000000B): MC→ESME, server initiates [v3.4+]

**Bind fields**:
- system_id: Username (C-octet string, max 16 chars)
- password: Auth credential (C-octet string, max 9 chars)
- system_type: Optional descriptor (C-octet string, max 13 chars)
- interface_version: 0x00 (auto), 0x34 (v3.4), 0x50 (v5.0)
- addr_ton, addr_npi, address_range: Optional ESME numbering plan

### Delivery Receipt Format

#### Via TLV (Recommended, v3.4+)
```
deliver_sm with esm_class bit 2 set:
  - message_state TLV (0x0427): uint8 (0=SCHEDULED, 1=ENROUTE, 2=DELIVERED, 3=EXPIRED, 4=DELETED, 5=UNDELIVERABLE)
  - receipted_message_id TLV (0x001E): original submit_sm_resp message ID
  - network_error_code TLV (0x0428): optional, network error code
```

#### Via short_message (Legacy, pre-v3.4 compatibility)
```
Text format example:
"id:123A456B sub:1 dlvrd:1 submit date:1702281424 done date:1702281424 stat:DELIVRD err:0 text:"

Fields:
  id: message ID allocated by SMSC
  sub: original number of parts submitted
  dlvrd: number of parts delivered
  submit date: YYMMDDhhmm (last 2 digits of year)
  done date: YYMMDDhhmm
  stat: Message state (DELIVRD, EXPIRED, DELETED, UNDELIVERABLE, ENROUTE, ACCEPT_IN, UNKNOWN)
  err: Network error code (3 digits, padded)
  text: Unused (empty)
```

### GSM 7-bit Encoding (DCS 0x00)
- **Characters**: 128 GSM 7-bit alphabet characters
- **Extension**: Prefix 0x1B + character for extended set (€, $, £, {, }, [, ], ~, etc.)
- **Size**: 160 characters per SMS (before concatenation overhead)
- **UDH overhead**: Each part loses ~7 octets to UDH header (IEI 0x00/0x08) → ~153 chars per part
- **Packing**: Bits are packed; 7 chars = 7 octets (no padding in first part), subsequent parts shift

### UCS-2 Encoding (DCS 0x08)
- **Characters**: 2 octets per character (Unicode/UCS-2)
- **Size**: 70 characters per SMS (140 octets / 2)
- **UDH overhead**: ~67 chars per part with concatenation
- **No special packing**: Direct 2-byte values

### Concatenation (Long Messages)
**Method 1: UDH IEI 0x00** (8-bit reference, standard)
```
UDH Header:
  Byte 0: UDH Length (3 bytes in this case)
  Byte 1: IEI = 0x00
  Byte 2: IEDL = 0x03
  Byte 3: Concatenation Reference (0-255)
  Byte 4: Total number of parts (1-255)
  Byte 5: This part's number (1-255, 1-indexed)

Example (3-part message):
  Part 1: [03][00][03][42][03][01] "content..."
  Part 2: [03][00][03][42][03][02] "content..."
  Part 3: [03][00][03][42][03][03] "content..."
```

**Method 2: UDH IEI 0x08** (16-bit reference, v3.4+, for high-volume)
```
UDH Header:
  Byte 0: UDH Length (4 bytes in this case)
  Byte 1: IEI = 0x08
  Byte 2: IEDL = 0x04
  Bytes 3-4: Concatenation Reference (0-65535, big-endian)
  Byte 5: Total number of parts
  Byte 6: This part's number

Example (3-part message with ref 300):
  Part 1: [04][08][04][01][2C][03][01] "content..."
  Part 2: [04][08][04][01][2C][03][02] "content..."
  Part 3: [04][08][04][01][2C][03][03] "content..."
```

**sar_msg_ref_num TLV** (v3.4+ alternative):
- Avoid if UDH concatenation suffices; for compatibility with SMPP routers using TLV-based splitting

### Error Codes (command_status / network_error_code)
**Common ESME_* codes**:
- 0x00000000: ESME_ROK (success)
- 0x00000001: ESME_RINVMSGLEN (message length invalid)
- 0x00000002: ESME_RINVCMDLEN (command length invalid)
- 0x00000003: ESME_RINVCMDID (invalid command ID)
- 0x00000004: ESME_RINVBNDSTS (incorrect bind status for command)
- 0x00000005: ESME_RALYBND (ESME already bound)
- 0x00000008: ESME_RSYSERR (system error)
- 0x0000000A: ESME_RINVSRCADR (invalid source address)
- 0x0000000B: ESME_RINVDSTADR (invalid destination address)
- 0x0000000D: ESME_RBINDFAIL (bind failed)
- 0x0000000E: ESME_RINVPASWD (invalid password)
- 0x0000000F: ESME_RINVSYSID (invalid system ID)
- 0x00000014: ESME_RMSGQFUL (message queue full)
- 0x00000058: ESME_RTHROTTLED (throttling error — rate limit exceeded)
- 0x000000FF: ESME_RUNKNOWNERR (unknown error)

**Network error codes** (in delivery receipt):
- 1-2: MT number unknown in HLR
- 5: MT number unknown in MSC
- 9: Illegal subscriber in MSC
- 60: Absent subscriber (no reason)
- 61: Absent subscriber (phone off)
- 62: Absent subscriber (out of coverage/battery flat)
- 255: Unknown

### Sequence Number Rules
- **Non-zero requirement**: 1 to 2^32-1 (0xFFFFFFFF)
- **Matching**: Response PDU must have same sequence_number as request
- **Incrementing**: Typical strategy: increment counter for each request
- **Wraparound**: OK to wrap from 0xFFFFFFFF back to 1 (skip 0)
- **Async handling**: Responses may arrive out of order; use seq# to correlate

### SMPP over TLS/Security
- **Port assignment**: Usually 3550 (non-standard; 2775 is plain TCP)
- **Mechanism**: TLS/SSL transport layer encryption (not built into SMPP)
- **Handshake**: Occurs before bind operation
- **Mutual auth**: Can use client certificates + server certs
- **Recommended**: For Dinstar bridge: support TLS on configurable port
- **Certificate pinning**: Optional for production Telegram/email gateway
- **v5.0 guidance**: Section 2.9 (security recommendations)

### Enquire Link (Keep-Alive)
- **PDU**: `enquire_link` (CMD 0x00000015) with sequence_number
- **Response**: `enquire_link_resp` (CMD 0x80000015) with same sequence_number
- **Timing**: Recommended every 30-60 seconds (esp. if no message traffic)
- **Purpose**: Detect broken connections, prevent idle timeouts
- **v3.4+ mandatory** for production implementations

### Window Size & Flow Control
- **bind PDU optional param**: `window_size` (not in all implementations)
- **Concept**: Max number of unacknowledged requests allowed at once
- **Default guidance**: 10-50 PDUs for most scenarios
- **v5.0 improvement**: `congestion_state` TLV in responses for dynamic adjustment
- **Example flow**:
  1. ESME sends 20 submit_sm PDUs
  2. MC responds with submit_sm_resp + congestion_state TLV (e.g., 85 = optimum)
  3. ESME monitors and adjusts rate: if congestion_state > 90, reduce; if < 80, increase
  4. Maintains optimal throughput without overwhelming either peer

---

## PART 4: IETF RFC REFERENCES (For Information)

**RFC 5724** — SMS URI Scheme
- Defines "sms:" URI format for SMS addressing
- Example: `sms:+447932000000`
- Relevant for integrating with web services but NOT part of SMPP protocol

**RFC 3966** — The 'tel' URI Scheme
- Telephone number URI format
- Example: `tel:+44-7932-000000`
- May be used in SMPP for address-related operations

**RFC 2822** — Internet Message Format (Email)
- Reference for text message encoding standards (not SMPP-specific)

**Note**: SMPP itself is not defined by IETF; it's a de facto industry standard maintained through SMPP.org and was originally developed by Logica. No RFC formally covers SMPP.

---

## PART 5: NOTES & UNKNOWNS

### Known Limitations
1. **3GPP PDFs**: Full 3GPP TS 23.038, 23.040 PDFs are increasingly paywalled by ETSI/3GPP after 2020. We have foundational knowledge from SMPP context; a production implementation should reference cached/licensed versions or RFC equivalents where available.
2. **TLS in SMPP v5**: Security section addresses TLS but does NOT define protocol-level encryption. All encryption is assumed to be at TCP/TLS layer, transparent to SMPP protocol.
3. **Dinstar UC2000-VE-4G specifics**: Not documented in public SMPP specs; will require device testing and possibly vendor documentation (outbind support, delivery receipt format, TLS expectations).
4. **Port assignments**: IANA assigns 2775 for SMPP. Port 3550 for TLS is COMMON but NOT STANDARDIZED. Dinstar may use custom ports; require config flexibility.

### Recommended Implementation Order
1. **Phase 1 (MVP)**: SMPP v3.4 TX/RX/TRX, basic deliver_sm, submission with GSM 7-bit + concatenation
2. **Phase 2**: TLS support, outbind handling, delivery receipts via TLV, error handling
3. **Phase 3**: SMPP v5.0 features (congestion_state, enhanced routing info), flow control tuning
4. **Phase 4**: Telegram/Email bridge, SIP MESSAGE interop

---

**Last Updated**: Dec 15, 2026
**Sources**: https://smpp.org/, SMPP_v3_3.pdf, SMPP_v3_4_Issue1_2.pdf, SMPP_v5.pdf, 3GPP/ETSI public references
