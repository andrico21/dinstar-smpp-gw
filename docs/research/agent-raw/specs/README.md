# SMPP Gateway Specifications Repository
**Purpose**: Authoritative reference materials for Rust SMPP gateway implementation  
**Generated**: Dec 15, 2026  
**Target Project**: Dinstar UC2000-VE-4G ↔ Telegram/Email/WhatsApp/REST/SIP bridge

---

## 📁 File Inventory

### Core Specifications (Downloaded ✓)
| File | Size | Type | Purpose |
|------|------|------|---------|
| `SMPP_v3_3.pdf` | 373 KB | PDF | SMPP v3.3 (1997) baseline; TX/RX only, no TRX |
| `SMPP_v3_4_Issue1_2.pdf` | 1.2 MB | PDF | **SMPP v3.4** (most deployed); TRX, outbind, TLVs |
| `SMPP_v5.pdf` | 1.1 MB | PDF | **SMPP v5.0** (latest); broadcast, congestion_state, security guidance |

### Reference Guides (Pre-Compiled ✓)
| File | Size | Purpose |
|------|------|---------|
| `SPECIFICATIONS_FACTSHEET.md` | 24 KB | **START HERE** — Condensed protocol facts, v3.4 vs v5.0 comparison, error codes, encoding rules, TLV reference |
| `smpp-org-homepage.md` | 8.2 KB | SMPP.org overview; session types, typical apps, data coding schemes (0x00-0x1D), message size limits |
| `README.md` (this file) | — | Navigation guide for implementation |

### Additional Resources (Local)
| File | Size | Purpose |
|------|------|---------|
| `DOWNLOAD_SUMMARY.md` | 3.5 KB | Tracking of download status and pending tasks |

---

## 🚀 Quick Start Guide

### I want to understand SMPP protocol basics
**Read in order**:
1. `smpp-org-homepage.md` — Overview, session types, typical use cases
2. `SPECIFICATIONS_FACTSHEET.md` **Part 1 & 3** — Protocol versions, PDU structure, key operations
3. `SMPP_v3_4_Issue1_2.pdf` or `SMPP_v5.pdf` — Formal spec (skim sections 1-4)

### I'm implementing PDU codec in Rust
**Read in order**:
1. `SPECIFICATIONS_FACTSHEET.md` **Part 3** — PDU structure diagram, bind operations, sequence number rules
2. `SMPP_v5.pdf` **Section 4** — Detailed PDU field definitions
3. Focus: `short_message` (254-octet limit), TLVs (tag-length-value format), command_id values

### I'm implementing delivery receipts (DLRs)
**Read in order**:
1. `SPECIFICATIONS_FACTSHEET.md` **Part 3 — Delivery Receipt Format** — TLV method (recommended) + text method (legacy)
2. `SMPP_v5.pdf` **Appendix B** — Example delivery receipt text format
3. Focus: `message_state` TLV (0x0427), `receipted_message_id` TLV (0x001E), `network_error_code` TLV (0x0428)

### I'm implementing GSM 7-bit encoding or long message concatenation
**Read in order**:
1. `SPECIFICATIONS_FACTSHEET.md` **Part 3 — GSM 7-bit Encoding & Concatenation** — Character set, packing rules, UDH IEI 0x00/0x08
2. `SMPP_v5.pdf` **Section 5.3.2.1** — User Data Header (UDH) format
3. External reference: GSM 7-bit alphabet + extension table (Wikipedia or 3GPP TS 23.038 if available)

### I'm implementing TLS/security
**Read in order**:
1. `SPECIFICATIONS_FACTSHEET.md` **Part 3 — SMPP over TLS/Security** — Port 3550, TLS handshake, cert handling
2. `SMPP_v5.pdf` **Section 2.9** — Security recommendations
3. Rust tools: `rustls` (pure Rust) or `tokio-native-tls` (native OpenSSL bindings)

### I'm implementing flow control / congestion handling
**Read in order**:
1. `SPECIFICATIONS_FACTSHEET.md` **Part 3 — Window Size & Flow Control** — Windowing concept, congestion_state TLV (v5.0)
2. `SMPP_v5.pdf` **Section 5.1.6.1** — Congestion state TLV (0x0409)
3. Strategy: Default window_size 10-50, monitor congestion_state in responses, adjust rate dynamically

---

## 📋 Protocol Summary (For Quick Reference)

### SMPP v3.4 (Recommended for MVP)
- **Status**: Industry standard, most widely deployed
- **Session types**: TX, RX, TRX (transceiver)
- **Key operations**: bind_*, submit_sm, deliver_sm, query_sm, cancel_sm, outbind, alert_notification, enquire_link
- **TLVs**: Supported (optional parameters)
- **Flow control**: Window-based (window_size in bind)
- **Delivery receipts**: Via TLV (message_state) or text format
- **interface_version**: 0x34
- **Sequence number**: 32-bit, non-zero, must match request→response

### SMPP v5.0 (Recommended for Production)
- **Status**: Latest/final version (2003)
- **Additional features**: 
  - Broadcast SMS (broadcast_sm)
  - Congestion state TLV (0x0409) for dynamic flow control
  - Enhanced routing info TLVs
  - USSD support
  - Number portability info
- **interface_version**: 0x50
- **Backward compatible**: With v3.4 (negotiate during bind)

### Core PDU Structure
```
PDU (all versions):
  Header (16 octets):
    - Length (u32): Total PDU size
    - Command ID (u32): Operation type
    - Command Status (u32): Error code (0 = success)
    - Sequence Number (u32): Non-zero, matches req↔resp
  
  Body (variable):
    - Mandatory fields (operation-specific)
    - Optional TLVs (tag-length-value triplets)
      - Tag (u16): Parameter ID
      - Length (u16): Value size
      - Value (variable): Parameter data
```

### Common Error Codes (command_status)
| Code | Meaning | Action |
|------|---------|--------|
| 0x00000000 | ESME_ROK | Success |
| 0x00000001 | ESME_RINVMSGLEN | Invalid message length → validation fix |
| 0x00000004 | ESME_RINVBNDSTS | Not bound → re-bind |
| 0x00000005 | ESME_RALYBND | Already bound → handle duplicate bind |
| 0x0000000E | ESME_RINVPASWD | Auth failed → check credentials |
| 0x00000014 | ESME_RMSGQFUL | Queue full → backoff + retry |
| 0x00000058 | ESME_RTHROTTLED | Rate limit exceeded → reduce submission rate |

---

## 🔧 Implementation Roadmap (Rust)

### Phase 1 — MVP (SMPP v3.4 TX/RX/TRX)
- [ ] PDU parser/serializer (tokio-based, non-blocking)
  - Header: length, command_id, command_status, sequence_number
  - Mandatory fields: system_id, password, system_type, etc.
  - Basic TLVs: message_state, receipted_message_id, network_error_code
  
- [ ] Session state machine
  - Bind states: unbound → bound_tx/rx/trx
  - Outbound bind request (server-initiated)
  - Unbind request/response
  
- [ ] SMS operations
  - `submit_sm` (send SMS, support GSM 7-bit + UCS-2)
  - `deliver_sm` (receive SMS + delivery receipts)
  - `enquire_link` (keep-alive every 30-60s)
  
- [ ] Long message support
  - UDH concatenation (IEI 0x00 for 8-bit ref)
  - Multi-part message reassembly
  
- [ ] Delivery receipts
  - Parse `message_state` TLV (0x0427)
  - Parse text format for legacy SMSC
  - Report to Telegram/Email bridge

### Phase 2 — Production (TLS, Flow Control, v3.4 Completeness)
- [ ] TLS/SSL support (rustls)
  - Non-standard port: 3550 (configurable)
  - Client cert + server cert verification
  
- [ ] Flow control
  - Window size tracking (default 10-50)
  - Queue management for submit_sm
  
- [ ] Additional operations
  - `query_sm` (message status)
  - `cancel_sm` (delete pending)
  - `replace_sm` (update message)
  - `alert_notification` (subscriber available)
  
- [ ] Error handling
  - Graceful backoff on ESME_RTHROTTLED
  - Automatic re-bind on ESME_RINVBNDSTS

### Phase 3 — Advanced (SMPP v5.0, Dynamic Flow Control)
- [ ] Negotiate interface_version 0x50
- [ ] Congestion state TLV (0x0409)
  - Monitor response values (0-100)
  - Adjust submission rate dynamically
  
- [ ] Enhanced delivery receipt fields
  - Routing info TLVs (source/dest network, node)
  - Billing identification pass-through
  
- [ ] Broadcast SMS (optional)
  - `broadcast_sm` operation
  - `query_broadcast_sm` for status

### Phase 4 — Multi-Protocol Bridge
- [ ] Telegram Bot API integration
- [ ] Email (SMTP) bridge
- [ ] WhatsApp integration (via API)
- [ ] REST API for message submission
- [ ] SIP MESSAGE interop (future, via 3GPP TS 24.341)

---

## 📚 External References (Not Included)

### 3GPP/ETSI Specifications (Paywalled)
- **3GPP TS 23.038**: GSM alphabet, language tables
  - Status: Paywalled by ETSI/3GPP
  - Fallback: Use SMPP v5 Appendix A + Wikipedia GSM 7-bit table
  
- **3GPP TS 23.040**: SMS technical realization (TP-layer, UDH)
  - Status: Paywalled
  - Fallback: Use SMPP v5 Section 5.3 (UDH format matches TP-UDH)
  
- **3GPP TS 24.341**: SMS over IP/SIP
  - Status: Lower priority; paywalled
  - Relevance: Future SIP MESSAGE bridge

### IETF RFCs (User to Obtain)
- **RFC 5724**: SMS URI scheme (`sms://...`)
- **RFC 3966**: Tel URI scheme (`tel:...`)
- **RFC 2822**: Email message format (reference only)

### Dinstar UC2000-VE-4G (Device-Specific)
- **Status**: Not in public SMPP specs
- **To determine**: 
  - Supported SMPP versions (v3.4? v5.0?)
  - Outbind support (server-initiated bind)
  - TLS capability & port assignment
  - Delivery receipt format preference
  - Max message size, rate limits
  - Custom TLV extensions (if any)
- **Action**: Device testing & vendor documentation required

---

## 🎯 Key Design Decisions for Implementation

### 1. SMPP Version Support
**Decision**: Implement v3.4 first (MVP), v5.0 features incrementally
- **Rationale**: v3.4 is most widely deployed; v5.0 is backward compatible; easier to add features later

### 2. Delivery Receipt Format
**Decision**: Prioritize TLV method (`message_state` TLV 0x0427), fallback to text format
- **Rationale**: TLVs are structured, unambiguous, easier to parse; text format is legacy but still common

### 3. Concatenation Method
**Decision**: Use UDH IEI 0x00 (8-bit reference) for MVP; support IEI 0x08 (16-bit) in Phase 2
- **Rationale**: IEI 0x00 covers up to 255 parts (sufficient for most use cases); IEI 0x08 for high-volume scenarios

### 4. Encoding Support
**Decision**: MVP = GSM 7-bit (DCS 0x00) + UCS-2 (DCS 0x08); extended encodings (UTF-8, ISO-8859-1) in Phase 2
- **Rationale**: GSM 7-bit and UCS-2 cover >95% of global SMS; others are less common

### 5. Flow Control
**Decision**: Window-based (Phase 1), upgrade to congestion_state TLV monitoring (Phase 3)
- **Rationale**: Windowing is simpler to implement; congestion monitoring adds sophistication for production

### 6. TLS/Security
**Decision**: Implement in Phase 2 (not MVP); default to plain TCP 2775, support TLS on 3550 (configurable)
- **Rationale**: MVP focus on protocol; TLS is critical for production but can be layered separately

### 7. Keep-Alive (Enquire Link)
**Decision**: Mandatory; send every 30-60 seconds (configurable) if no message traffic
- **Rationale**: Spec recommendation; prevents connection timeout, detects dead links early

---

## ⚠️ Known Unknowns & Limitations

### Not in Public SMPP Specs
1. **Dinstar UC2000-VE-4G specifics**
   - Supported SMPP versions
   - Outbind behavior (how often? with what fields?)
   - Delivery receipt format preference
   - Custom TLV extensions
   - **Action**: Require device testing + vendor docs

2. **Telegram/Email/WhatsApp bridge API details**
   - Rate limits, quota per channel
   - Message format requirements (plain text? HTML? Markdown?)
   - Callback/webhook delivery confirmation
   - **Action**: Refer to official API docs (Telegram Bot API, SendGrid SMTP, WhatsApp Business API)

3. **SIP MESSAGE interop** (Phase 4)
   - Mapping SMPP fields to SIP headers
   - **Action**: Refer to 3GPP TS 24.341 (paywalled; fallback to RFC 3261 SIP basics)

### 3GPP Specifications (Paywalled)
- **TS 23.038** (Alphabets): Full spec paywalled; use SMPP v5 Appendix A + public GSM 7-bit tables
- **TS 23.040** (SMS realization): Full spec paywalled; use SMPP v5 Section 5.3 for UDH format
- **TS 24.341** (SMS over IP): Lower priority; paywalled

### Design Decisions Deferred
- Port assignment for TLS (3550 is common but not standardized; Dinstar may differ)
- Max PDU size (practical limit ~64 KB for message_payload; no hard spec requirement)
- Sequence number reuse strategy (wrap OK, but need careful correlation in async scenario)

---

## 📞 Support & Troubleshooting

### "My SMPP connection keeps dropping"
- Check: Enquire link interval (should be 30-60s max)
- Check: TCP keepalive settings (may need OS-level tuning)
- Reference: `SPECIFICATIONS_FACTSHEET.md` **Part 3 — Enquire Link**

### "Delivery receipts look malformed"
- Check: Is device sending TLV method or text method?
- Reference: `SPECIFICATIONS_FACTSHEET.md` **Part 3 — Delivery Receipt Format**
- Action: Parse both formats, log the raw PDU for debugging

### "Long messages getting split wrong / truncated"
- Check: UDH concatenation header (IEI 0x00 vs 0x08)
- Check: GSM 7-bit packing (chars lose ~7 octets to UDH, leaving ~153 chars per part)
- Reference: `SPECIFICATIONS_FACTSHEET.md` **Part 3 — Concatenation & GSM 7-bit Encoding**

### "Dinstar device not accepting my bind"
- Check: interface_version (try 0x34, 0x50, 0x00 for auto-negotiate)
- Check: Credentials (system_id, password) must match device config
- Check: TLS requirement (some Dinstar configs require port 3550)
- Action: Enable detailed logging, capture raw PDU bytes, compare to spec examples

---

## 📄 Document Versions & Maintenance

| File | Last Updated | Maintainer |
|------|--------------|-----------|
| README.md (this) | Dec 15, 2026 | — |
| SPECIFICATIONS_FACTSHEET.md | Dec 15, 2026 | — |
| smpp-org-homepage.md | Dec 15, 2026 | — |
| SMPP_v3_3.pdf | 1997 | SMPP.org (Logica) |
| SMPP_v3_4_Issue1_2.pdf | Oct 12, 1999 | SMPP.org (Logica) |
| SMPP_v5.pdf | 2003 | SMPP.org (Logica) |

**Note**: SMPP specifications are stable (1997-2003 vintage). No changes expected. 3GPP specs are updated per release cycles but are paywalled after 2020.

---

## 🏁 Next Steps

1. **Clone this directory** to your Rust project: `refs/specs/`
2. **Read** `SPECIFICATIONS_FACTSHEET.md` **Part 1 & 3** for protocol overview
3. **Start Phase 1 implementation** (PDU codec, bind/submit_sm/deliver_sm)
4. **Test against Dinstar** device; capture unknown behaviors
5. **Document** Dinstar-specific deviations in separate `DINSTAR_NOTES.md`

---

**Repository Location**: `/tmp/opencode/refs/specs/`  
**Total Size**: ~2.7 MB  
**Status**: 🟢 Complete (MVP reference ready)  
**Last Sync**: Dec 15, 2026
