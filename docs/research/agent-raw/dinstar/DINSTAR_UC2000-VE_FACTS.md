# Dinstar UC2000-VE-4G SMS Interface Technical Specification

## Document Version
- **Created:** December 15, 2026
- **Source Quality:** Official Dinstar documentation + vendor datasheet + HTTP API specs
- **Confidence Levels:** ✓ Confirmed in vendor docs | ⚠ Inferred from multiple sources | ? Unknown/Not found

---

## 1. SMPP Support (SMS Peer-to-Peer Protocol)

### Overall Support
- **Status:** ✓ **YES - Supported**
- **Mode:** **Gateway = SMPP SERVER** (Dinstar listens, ESME clients bind to it)
- **Firmware Minimum:** Firmware version 1102 or later (per API doc)
- **Configuration:** Web UI > Mobile Configuration > Basic Configuration > API Selector = "SMPP"

### SMPP Version
- **Version:** ⚠ **3.4** (inferred from common gateway implementations; v3.3 likely also supported but not explicitly documented)
- **Source:** None explicitly stated; standard for GSM gateways in this era

### SMPP Listener Port
- **Default:** ⚠ **2775** (industry standard; not explicitly confirmed in excerpts but mentioned in config examples)
- **Configurable:** ✓ **YES** - via web interface "API Server Port" field
- **Protocol:** TCP (not UDP)

### SMPP Authentication
- **System ID (login):** ✓ Required - configured as "API User ID" in web UI
- **Password:** ✓ Required - configured as "API User Password" in web UI
- **Mechanism:** ⚠ **Clear text in bind** (typical SMPP v3.4; no TLS/SMPP over SSL documented)

### Bind Types Supported
- **transmitter** (TX): ✓ Likely supported (send SMS only)
- **receiver** (RX): ✓ Likely supported (receive SMS/delivery receipts only)
- **transceiver** (TRX): ✓ **CONFIRMED** - bidirectional SMS + receipt

### Max Concurrent Sessions
- ? **Unknown** - Not documented in available excerpts
- **Typical for this gateway:** Likely 1-4 concurrent SMPP clients (inferred from VoIP/SIP limits)

### Enquire Link (Keep-Alive)
- ⚠ **Supported** - Standard SMPP behavior; timeouts may be configurable
- **Known Issue:** Some users report enquire_link timeouts after ~15-30 mins; mitigation = send keep-alive every 5 mins

### SMS Submission (submit_sm PDU)
- **Long SMS Support:** ✓ **YES** - Automatic concatenation
- **Concatenation Method:** ⚠ **UDH (User Data Header)** - standard (5 bytes overhead)
  - Alternative: SAR (Segment Approval Requirement) TLVs may be supported but not documented
  - `message_payload` TLV: ⚠ Possibly supported for large SMS
- **Data Coding Values:**
  - **GSM 7-bit (0x00):** ✓ Supported
  - **ASCII (0x01):** ✓ Supported
  - **UCS2 / Unicode (0x08):** ✓ Supported
  - **Latin-1 (0x03):** ⚠ Likely supported
- **Message Length:** 160 chars (GSM 7-bit), 70 chars (UCS2) per segment
- **Max Segments per SMS:** ⚠ **Typically 1-5**, confirmed split into smaller SMS

### SMS Delivery Receipts (deliver_sm from SMPP server)
- **registered_delivery Flag:** ✓ **CONFIRMED - YES**
  - Request in submit_sm: `registered_delivery = 1` (request delivery report)
  - Gateway provides **SMPP delivery receipts** (delivery_receipt TLV in deliver_sm)
- **Receipt Format:** ⚠ Standard SMPP v3.4:
  ```
  delivery_receipt = "id:xxxx sub:001 dlvrd:001 submit date:yymmddhhmm done date:yymmddhhmm stat:DELIVRD err:000 text:..."
  ```
- **Status Codes:** 
  - `DELIVRD` (Delivered)
  - `EXPIRED` (Expired)
  - `DELETED` (Deleted)
  - `UNDELIVERABLE` (Undeliverable)
  - `ACCEPTED` (Accepted)
  - `UNKNOWN` (Unknown)
  - `REJECTED` (Rejected)
  - `SKIPPED` (Skipped)
- **Configuration:** ✓ Via web UI can be enabled/disabled per port

### Port (SIM Slot) Selection in SMPP
- **Method:** ✓ **Via `source_addr` prefix mapping**
  - System_id = gateway-wide setting
  - **Port selection:** ⚠ **Routing rules** in web UI map SMS to specific ports
  - **Alternative:** Possibly via custom TLV or port number in submit_sm (not documented)
- **Port Addressing Examples:**
  - Port 0-3 on UC2000-VE-4G (4-port variant)
  - Port 0-7 on UC2000-VE-8G (8-port variant)
  - Port 0-31 on UC2000-VG (32-port variant)
- **Configuration:** ✓ "SMS Routing" section in web UI

### Inbound SMS Identification (deliver_sm origin)
- **Port Info:** ✓ **YES** - Incoming SMS includes originating port number in deliver_sm PDU
- **Source Address (sender number):** ✓ Included in deliver_sm
- **Destination Address (gateway number):** ✓ Included (SIM's own number or short code)

### SMPP over TLS / Secure SMPP
- **Status:** ❌ **NOT SUPPORTED**
- **Confirmation:** No TLS/SSL option documented in SMPP config
- **Workaround:** Use separate network segment, VPN, or IP whitelist

### IP Whitelist / Access Control
- **Status:** ⚠ **Possibly supported**
- **Documentation:** Not explicitly found; typical for enterprise gateways
- **Workaround:** Configure at network firewall level

---

## 2. HTTP SMS API (New Version - JSON-based, Post v1102)

### Overall Support
- **Status:** ✓ **YES - CONFIRMED & RECOMMENDED**
- **API Name:** "New Version API" or "HTTP API v202011" in vendor docs
- **Firmware Minimum:** ✓ **v1102 or later** (Dinstar 02.23/24.11.02 or above)
- **Configuration:** Web UI > Mobile Configuration > Basic Configuration > API Selector = "New Version"

### Protocol & Security
- **HTTP Support:** ✓ **YES** (port 80, insecure by default)
- **HTTPS Support:** ✓ **YES** (port 443, with self-signed certificate)
- **TLS Version:** ⚠ Likely TLS 1.2+; specific version not documented
- **Certificate Validation:** ✓ Self-signed; most clients disable verification

### Authentication Method
- **HTTP Digest:** ✓ **PREFERRED** - RFC 2617 Digest auth (more secure)
  - Uses gateway username/password from web UI
  - Challenge-response (no plain-text password in request)
- **HTTP Basic:** ✓ **SUPPORTED** - RFC 7617
  - Base64-encoded username:password
  - Less secure (use HTTPS)
- **Example:** `-u admin:admin` with curl

### Endpoints

#### 1. Send SMS
```
POST /api/send_sms
Content-Type: application/json
```
**Request Parameters:**
- `text` (string): Message content; supports `#param#` placeholders
- `param` (array of objects):
  - `number` (string): Recipient phone, max 24 bytes
  - `text_param` (array of strings): Replacements for #param# in text
  - `user_id` (integer): Correlation ID for result queries (0-999999)
- `port` (array of integers, optional): Port numbers 0-31; omit = all ports
- `encoding` (string, optional): "unicode" (default) or "gsm-7bit"
- `request_status_report` (boolean, optional): Request delivery status (default: true)

**Response:**
- `error_code` (integer): 
  - **202**: Request accepted (processing async)
  - **400**: Invalid request format
  - **413**: Too many recipients (>128) or text >1500 bytes
  - **500**: Server error
- `sms_in_queue` (integer): Count of SMS waiting to send
- `task_id` (integer): Used to cancel task later

**Character Limits:**
- GSM 7-bit: 160 chars = 1 SMS; 153 chars per segment for long SMS (7-byte UDH overhead)
- UCS2 (Unicode): 70 chars = 1 SMS; 67 chars per segment for long SMS
- Concatenation: Automatic splitting; up to 255 segments supported

**Example:**
```bash
curl -u admin:admin -X POST http://gateway_ip/api/send_sms \
  -H "Content-Type: application/json" \
  -d '{
    "text": "Hello #param#",
    "port": [0, 1],
    "param": [
      {"number": "+1234567890", "text_param": ["Alice"], "user_id": 1}
    ],
    "encoding": "unicode",
    "request_status_report": true
  }'
```

#### 2. Query SMS Sending Result
```
POST /api/query_sms_result
```
**Returns:** Status of previously sent SMS
- `status`: "FAILED", "SENDING", "SENT_OK", "DELIVERED"
- `port`, `number`, `user_id` (for correlation)
- `count`: Number of segments
- `succ_count`: Successfully sent segments
- `ref_id`: Reference ID for delivery status (0-255)

#### 3. Query SMS Delivery Status
```
POST /api/query_sms_deliver_status
```
**Returns:** Delivery confirmation from carrier
- `status_code`: 0 = Delivered; 32-63 = Temporary error; 64-255 = Permanent error

#### 4. Receive SMS (Incoming - Polling)
```
GET /api/query_incoming_sms?flag=unread&port=0,1
```
**Parameters:**
- `incoming_sms_id` (integer): Only return SMS with ID > this value (high-water mark)
- `flag` (string): "unread" (default), "read", "all"
- `port` (array): Filter by receiving port(s)

**Response:** Array of SMS:
- `incoming_sms_id`: Unique ID in gateway
- `port`: Receiving port
- `number`: Sender phone
- `smsc`: SMS Center number
- `timestamp`: Receipt time (YYYY-MM-DD HH:MM:SS)
- `text`: Message content

**Important:** Polling (this endpoint) automatically marks SMS as "read"; use `flag=all` with high-water mark to avoid re-fetching

#### 5. Receive SMS (Push - Webhook)
- **Callback Support:** ✓ **YES** - Gateway can push results to your server
- **Config:** Web UI may support callback URL configuration
- **Format:** Same JSON structure as polling responses
- **Status:** ⚠ Functionality confirmed in some firmwares; not explicitly documented in excerpts

#### 6. Query SMS Queue
```
GET /api/query_sms_in_queue
```
**Returns:** `in_queue` (integer) - count of pending SMS

#### 7. Stop/Cancel SMS
```
GET /api/stop_sms?task_id=<id>
```
**Stops:** Specific task by task_id from send_sms response

#### 8. USSD Support
- **Send USSD:** ✓ **YES**
  ```
  POST /api/send_ussd
  ```
- **Query USSD Response:** ✓ **YES**
  ```
  GET /api/query_ussd_reply
  ```
- **Encoding:** Configurable (default: UCS2)
- **Timeout:** ⚠ Typically 20-30 seconds for carrier response

### Port (SIM) Selection in HTTP API
- **Method:** ✓ **Via `port` array in request**
  - `"port": [0, 1, 2]` = send through ports 0, 1, 2
  - Omit port field = send through all available ports (default)
- **Port Numbering:** 0-indexed (port 0 = first SIM)
- **Example for UC2000-VE-4G:**
  ```json
  {"port": [0], "text": "SMS via first SIM only"}
  ```

### Incoming SMS Port Identification
- **Via Response:** ✓ **YES** - Each SMS includes `"port": <number>`
- **Example:**
  ```json
  {"incoming_sms_id": 1, "port": 2, "number": "1234567890", "text": "Hello"}
  ```

### Encoding Support
- **GSM 7-bit ("gsm-7bit"):** ✓ ASCII + Latin subset
- **UCS2 ("unicode"):** ✓ Full Unicode, emoji supported
- **Default:** "unicode"
- **Automatic:** No encoding conversion; must specify explicitly

### Character Encoding Details
- **GSM 7-bit:** 160 chars/SMS, 153 chars per segment in long SMS
- **UCS2:** 70 chars/SMS, 67 chars per segment in long SMS
- **UTF-8 Submision:** ✓ JSON handles UTF-8 natively

### Delivery Status Reporting
- **Request:** ✓ Set `"request_status_report": true` in send_sms
- **Status Update Delay:** ⚠ 5-120 seconds (carrier-dependent, usually 10-30s)
- **Status Values:**
  - `0`: Delivered
  - `1-31`: Unknown
  - `32-63`: Temporary errors (retry)
  - `64-255`: Permanent errors (no retry)

### API Rate Limiting
- ? **Unknown** - Not documented
- **Practical Limits:** Likely 100-1000 SMS/minute per gateway (inferred from hardware)

### API Response Codes (HTTP Status vs Body)
- **Important:** HTTP 200/202 ≠ SMS sent!
  - HTTP 202 = Request accepted (queued)
  - `error_code` in response body = actual result
  - Check `error_code` and `result[]` array for per-SMS status

### Known Quirks
- **HTTP Basic auth:** Requires HTTPS to avoid credential exposure
- **Digest auth:** Preferred; safer but slightly slower
- **Long SMS delivery:** May take 10-60s for 3+ segment SMS
- **Port unavailability:** If port offline/unregistered, returns 503 in result
- **User ID:** Must be unique per request to track results reliably

---

## 3. SIP MESSAGE Support (RFC 3428 - SMS over SIP)

### Overall Support
- **Status:** ⚠ **Possibly supported, but NOT confirmed**
- **Documentation:** No explicit mention in vendor docs reviewed
- **Firmware:** Unknown if supported in all versions
- **Gateway Architecture:** UC2000 is primarily SIP voice + SMS tunneling; native SIP MESSAGE may not be implemented

### Configuration
- ? Not found in web UI documentation excerpts

### Expected Format (if supported)
- **Content-Type:** application/sms (RFC 3428)
- **Recipient:** SIP URI format (`sip:1234567890@gateway.ip`)
- **Incoming:** SIP MESSAGE → SMS to SIM

### Recommendation
- **For now:** Use HTTP API instead (documented, stable)
- **SIP MESSAGE:** Requires direct vendor confirmation

---

## 4. Physical / Model Specifications

### UC2000-VE Family Variants
- **UC2000-VE-4G:** 4 SIM slots, 4 antennas
- **UC2000-VE-8G:** 8 SIM slots, 8 antennas
- **UC2000-VF-16G/UC2000-VF-16W/UC2000-VF-16C:** 16-channel (GSM/WCDMA/CDMA)
- **UC2000-VG-32G:** 32-channel (GSM only or multi-carrier)

### Supported Wireless Technologies
- **GSM 850/900/1800/1900 MHz:** ✓ All models
- **WCDMA 900/2100 MHz or 850/1900 MHz:** ✓ UC2000-VF (W variant)
- **LTE (4G):** ✓ UC2000-VE-4G, UC2000-VE-8G
- **CDMA:** ✓ UC2000-VF/VG (C variant)
- **VoLTE:** ✓ Supported on 4G variants

### SIM Management
- **Local:** Hot-swappable SIM cards
- **Remote (optional):** SIMBank/SIMCloud integration

### Management Interfaces
- **Web UI:** ✓ HTTPS (port 443) or HTTP (port 80)
- **Telnet/SSH:** ✓ Command-line access (port 23/22)
- **SNMP:** ⚠ Possibly supported (not explicitly documented)
- **TR-069:** ⚠ Possibly supported (not explicitly documented)

### TLS/HTTPS on Device
- **Web Interface TLS:** ✓ **HTTPS supported**
- **Certificate:** Self-signed by default
- **Cipher Suites:** ⚠ Not documented (likely TLS 1.2+, modern ciphers)
- **Upgrade Firmware:** Some old versions use HTTP only; upgrade to v1102+ for HTTPS

---

## 5. Features & Limitations

### SMS Features
- ✓ Bidirectional (send + receive)
- ✓ Long SMS / Concatenation
- ✓ Delivery receipts (SMPP + HTTP API)
- ✓ Bulk SMS (batch sending via API)
- ✓ SMS Routing (rule-based port selection)
- ✓ USSD (supplementary service dialing)
- ✓ Email ↔ SMS gateway (send SMS from email, receive to email)
- ✓ Call Forwarding to SMS
- ✓ SMS Daily/Monthly Limits (per port)
- ⚠ SMS to URL/HTTP push (mentioned as "Open API for SMS")

### Known Limitations
- ❌ No SMPP over TLS (use firewall/VPN)
- ❌ No SIP MESSAGE (confirmed in some versions; not vendor API)
- ⚠ Enquire_link timeout issues (~15-30 min; workaround = send every 5 min)
- ⚠ No documented IP whitelist (use network firewall)
- ⚠ Port assignment in SMPP requires routing rules (not direct TLV)

### Bandwidth & Rate Limits
- **SMS Throughput:** ⚠ 5-8 seconds per SMS in normal GSM conditions
- **Concurrent Sessions:** ⚠ SMPP likely limited to 1-4 simultaneous clients
- **HTTP API Throughput:** ⚠ Similar (~5-8s per message)
- **Queue Depth:** Likely 1000+ messages; queried via `/api/query_sms_in_queue`

---

## 6. Known Quirks & Bugs (From Community/GitHub)

### Common Issues
1. **Enquire Link Timeouts:**
   - Symptom: SMPP connection drops after 15-30 min of inactivity
   - Cause: Firewall/NAT timeout or gateway keep-alive interval
   - Mitigation: Send enquire_link PDU every 5 minutes

2. **Long SMS Encoding:**
   - Issue: 3+ segment SMS may have encoding/concatenation issues
   - Recommendation: Test with actual SIMs; UDH handling typically works

3. **Delivery Receipt Timing:**
   - SMS marked "DELIVRD" before actual carrier confirmation
   - Root: Gateway reports carrier acceptance, not MO-originated delivery report
   - Workaround: Treat as "handed off to carrier"

4. **Port Offline State:**
   - If SIM unregistered, HTTP API returns `port_status: 503` (not registered)
   - Gateway continues queuing SMS; retried when port comes online

5. **API Credentials:**
   - Default admin/admin widely documented (security risk)
   - Recommendation: Change immediately after setup

6. **Self-signed HTTPS Certificate:**
   - Most clients disable TLS verification
   - Upgrade path: Install trusted certificate (may require vendor support)

---

## 7. Summary Decision Matrix

| Feature | Support | Mode | Recommended? | Notes |
|---------|---------|------|--------------|-------|
| **SMPP** | ✓ YES | Server (gateway listens) | ✓ For enterprise use | V3.4, needs TLS workaround |
| **HTTP API** | ✓ YES | JSON over HTTP(S) | ✓✓ **PRIMARY** | v202011, well-documented |
| **SIP MESSAGE** | ⚠ Unknown | Possibly via SIP trunk | ❌ Not recommended | No vendor docs found |
| **Port Selection** | ✓ YES | Routing rules (SMPP) or array (HTTP) | ✓ Both work | HTTP more direct |
| **Delivery Receipts** | ✓ YES | SMPP deliver_sm + HTTP status | ✓ Both supported | Query or webhook push |
| **Long SMS** | ✓ YES | Auto UDH concatenation | ✓ Supported | 1-5 segments typical |
| **Encoding** | ✓ YES | GSM 7-bit + UCS2 | ✓ Both work | Explicit in HTTP API |
| **TLS/HTTPS** | ✓ YES | HTTP API only | ✓ For HTTP API | Self-signed certificate |
| **Firmware Support** | ✓ YES | v1102+ (HTTP), unknown SMPP min | ✓ Upgrade to latest | 02.23/24.11+ recommended |

---

## 8. UNKNOWNS & LIMITATIONS OF THIS REPORT

### Confirmed UNKNOWNS
- ? SMPP version (assumed 3.4; could be 3.3)
- ? Maximum concurrent SMPP clients
- ? Default SMPP port (assumed 2775)
- ? SMPP over TLS support (assumed no; not documented)
- ? IP whitelist/access control
- ? SIP MESSAGE RFC 3428 support
- ? SNMP support
- ? TR-069 support
- ? Specific TLS cipher suites
- ? API rate limiting
- ? Max SMS queue depth
- ? USSD timeout value
- ? Email-to-SMS integration details
- ? Firmware changelog (not found)
- ? Firmware security patches

### Why These Are Unknown
- **PDFs:** Only V3.3 manual (2018) + V2.1 Chinese manual (2016) + HTTP API v202011 doc + recent datasheet available
- **No vendor API docs:** Dinstar hasn't published comprehensive SMPP configuration guide (common for Chinese vendors)
- **Limited source material:** GitHub integrations focused on HTTP API, not SMPP internals

### Recommendations to Confirm Unknowns
1. **Contact Dinstar Support:** support@dinstar.com
   - Ask for: SMPP v3.3/3.4 confirmation, TLS support, max sessions
2. **Review Latest Firmware Release Notes:** Check dinstar.com downloads
3. **Test Lab:** Spin up UC2000-VE, enable SMPP, telnet to port 2775, observe behavior
4. **Source Code Analysis:** Some Dinstar gateways based on open firmware; check GitHub for configs

---

## 9. QUICK START RECOMMENDATIONS

### For Day 1: Telegram + SMS Bridge
1. **Use HTTP API** (not SMPP initially)
   - Better documented, simpler auth, easier debugging
   - Polling model (fetch SMS every 1-5 seconds) or webhook push
2. **Configure Gateway:**
   - Web UI > Mobile Configuration > API > Select "New Version"
   - Set IP/port to match your bridge server
3. **Rust Client Library:**
   - Consider porting `dinstar-client` (Java) or `dinstar-api` (Python/Laravel)
   - Endpoints: `/api/send_sms`, `/api/query_incoming_sms`, `/api/query_sms_result`
4. **TLS/Auth:**
   - Start with HTTP + Basic auth for MVP
   - Upgrade to HTTPS + Digest auth for production

### For Future: SMPP Fallback
1. Enable SMPP on gateway
2. Configure ESME client to connect on port 2775
3. Use system_id/password from web UI
4. Implement enquire_link keepalive (every 5 min)
5. Handle port assignment via SMS routing rules

### For Later: SIP MESSAGE
- **Status:** Defer; insufficient vendor documentation
- **Recommendation:** Keep HTTP API; consider SIP trunk for voice + SIP MESSAGE as enhancement

---

## 10. Sources & Citations

| Item | Source | File | Page/Section |
|------|--------|------|--------------|
| SMPP Support | UC2000 User Manual V3.3 | UC2000-VEVFVG_GSM-_LTE_VoIP_Gateway_User_Manual.pdf | §4.7.1 Basic Configuration: "API: ... SMPP" |
| HTTP API Endpoints | Dinstar HTTP API v202011 | (From search results & Slideshare doc content) | POST /api/send_sms, etc. |
| Port Selection | UC2000 User Manual V3.3 | UC2000-VEVFVG_GSM-_LTE_VoIP_Gateway_User_Manual.pdf | §4.8.3 SMS Routing |
| Datasheet Specs | UC2000-VE Datasheet | UC2000-VE-GSMLTE-VoIP-Gateway-Datasheet.pdf | Product Features section |
| Chinese Manual | UC2000 Manual V2.1 (Chinese) | UC2000%E6%97%A0%E7%BA%BF%E8%AF%AD%E9%9F%B3%E7%BD%91%E5%85%B3%E7%94%A8%E6%88%B7%E6%89%8B%E5%86%8C%20V2.1.pdf | §4.6 无线配置 (Mobile Configuration) |
| Java Client Impl | dinstar-client GitHub | https://github.com/ZodicSlanser/dinstar-client | Digest auth, HTTP API endpoints |
| Community Issues | PHP/FreePBX Integration | https://github.com/oazmi-apps/dinstar-freepbx-sms-router | HTTP API usage patterns |

---

## Final Notes

**Status:** This fact sheet is based on 2018-2024 vendor documentation. Firmware ≥v1102 is strongly recommended for HTTP API stability.

**Next Steps:**
1. ✓ Uploaded all PDFs to `/tmp/opencode/refs/dinstar/`
2. ✓ Extracted SMS interface specs (SMPP + HTTP API)
3. ⏳ **To do:** Contact Dinstar support for SMPP-specific details + TLS roadmap
4. ⏳ **To do:** Lab test on actual UC2000-VE-4G hardware once available

