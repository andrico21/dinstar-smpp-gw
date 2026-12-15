# Dinstar UC2000-VE-4G SMS Interface Documentation

## Collection Contents

This directory contains official Dinstar documentation and extracted technical specifications for the UC2000-VE-4G GSM/LTE VoIP Gateway, with focus on SMS/SMPP/HTTP API interfaces required for Telegram gateway integration.

### Downloaded Files

| File | Size | Type | Firmware Version | Contents |
|------|------|------|------------------|----------|
| `UC2000-VEVFVG_GSM-_LTE_VoIP_Gateway_User_Manual.pdf` | 3.0 MB | PDF | v3.3 (02/04.23.13.01) | **PRIMARY REFERENCE** - Comprehensive web UI configuration guide, SMS/SMPP/HTTP API setup |
| `UC2000-VE-GSMLTE-VoIP-Gateway-Datasheet.pdf` | 333 KB | PDF | Current | Hardware specs, LTE bands, features summary |
| `UC2000%E6%97%A0%E7%BA%BF%E8%AF%AD%E9%9F%B3%E7%BD%91%E5%85%B3%E7%94%A8%E6%88%B7%E6%89%8B%E5%86%8C%20V2.1.pdf` | 280 KB | PDF | v2.1 (08231110, 2016) | Chinese manual - legacy reference |
| `Dinstar_HTTP_API_v202011_alt.pdf` | 1.1 MB | HTML/PDF | v202011+ | Slideshare HTML capture of HTTP API documentation |
| `Dinstar_HTTP_API_v202011.md` | 3.5 KB | Markdown | v202011+ | **CURATED EXTRACT** - JSON HTTP API endpoint reference |
| `DINSTAR_UC2000-VE_FACTS.md` | 21 KB | Markdown | v3.3+ | **AUTHORITATIVE SUMMARY** - SMS feature matrix, decision guide, known issues |

### File Verification

**Verification Command:**
```bash
cd /tmp/opencode/refs/dinstar
file *.pdf *.md
md5sum *.pdf *.md
```

**Last Updated:** 2026-12-15 23:39 UTC

---

## Quick Reference

### Decision: SMPP vs HTTP API

| Aspect | SMPP | HTTP API |
|--------|------|----------|
| **Status** | ✓ Supported (Gateway = Server) | ✓ Supported (Recommended) |
| **Configuration** | Web UI > Mobile Configuration > API = "SMPP" | Web UI > Mobile Configuration > API = "New Version" |
| **Port** | ~2775 (configurable) | 80/443 (configurable) |
| **Auth** | system_id/password | HTTP Digest or Basic |
| **Endpoints** | bind, submit_sm, deliver_sm, etc. | POST /api/send_sms, GET /api/query_incoming_sms, etc. |
| **Port Selection** | Via SMS routing rules | Via `"port": [0,1,2]` array in JSON |
| **TLS** | ❌ No | ✓ Yes (self-signed) |
| **Learning Curve** | Moderate (SMPP protocol) | Low (HTTP + JSON) |
| **For Day 1** | Start here if SMB legacy | ✓✓ **PRIMARY** |
| **Known Issues** | enquire_link timeouts (~15-30 min) | Generally stable |

**→ Recommendation:** Use HTTP API for initial Telegram bridge; SMPP as fallback.

---

## Configuration Quick Start

### HTTP API (Recommended)

**Step 1: Enable on Gateway**
```
1. Access web UI: https://192.168.11.1 (default admin/admin)
2. Navigate: Mobile Configuration > Basic Configuration
3. API Selector: Set to "New Version"
4. Save and reboot
```

**Step 2: Example Send SMS (curl)**
```bash
curl -u admin:admin -X POST http://gateway_ip/api/send_sms \
  -H "Content-Type: application/json" \
  -d '{
    "text":"Hello #param#",
    "port":[0],
    "param":[{"number":"1234567890","text_param":["World"],"user_id":1}],
    "encoding":"unicode"
  }'
```

**Step 3: Example Receive SMS (curl)**
```bash
curl -u admin:admin "http://gateway_ip/api/query_incoming_sms?flag=unread"
```

---

## Technical Highlights

### SMS Features Supported
- ✓ Bidirectional SMS (send + receive)
- ✓ Long SMS / Concatenation (automatic UDH splitting)
- ✓ Delivery receipts (SMPP deliver_sm + HTTP query)
- ✓ Bulk SMS (batch via API)
- ✓ Encoding: GSM 7-bit (160 chars) + UCS2/Unicode (70 chars)
- ✓ USSD (supplementary service dialing)
- ✓ Per-port routing (4-32 SIM slots depending on variant)

### Known Limitations
- ❌ SMPP over TLS: Use firewall/VPN
- ⚠ SMPP keep-alive: Send enquire_link every 5 minutes
- ⚠ Self-signed HTTPS cert on gateway
- ⚠ No documented IP whitelist (configure at network layer)

### Port Addressing
- **UC2000-VE-4G:** Ports 0-3 (4 SIM slots)
- **UC2000-VE-8G:** Ports 0-7 (8 SIM slots)
- **UC2000-VF-16G:** Ports 0-15 (16 slots)
- **UC2000-VG-32G:** Ports 0-31 (32 slots)

### Wireless Support
- GSM: 850/900/1800/1900 MHz
- WCDMA/3G: 900/2100 MHz (VF variant)
- LTE/4G: Multiple bands (VE-4G, VE-8G)
- VoLTE: Supported on 4G variants

---

## Implementation Notes

### For Rust SMPP Gateway

**HTTP API Client:**
1. Port the existing `dinstar-client` (Java) or `dinstar-api` (Laravel) to Rust
2. Use `reqwest` or `hyper` for HTTP client
3. Endpoints to implement:
   - `POST /api/send_sms`
   - `GET /api/query_incoming_sms` (polling or webhook)
   - `POST /api/query_sms_result`
   - `GET /api/query_sms_in_queue` (optional, for monitoring)

**SMPP Client:**
1. Use Rust `smpp` crate or port from C
2. Connect to `gateway_ip:2775` (default)
3. Bind as transceiver (send + receive)
4. Implement enquire_link keepalive (critical!)
5. Map port numbers to SIM slots via routing rules

### Firmware Requirements
- **HTTP API:** Firmware v1102 or later (Dinstar 02.23/24.11+ recommended)
- **SMPP:** Firmware version not explicitly documented (assume v1102+)
- **Upgrade Path:** Contact support; upgrades must follow version chain (e.g., v10 → v11 → v12 → v13)

---

## Known Quirks & Troubleshooting

### SMPP Enquire Link Timeout
**Problem:** Connection drops after 15-30 minutes of inactivity
**Cause:** Firewall/NAT timeout or missing keep-alive
**Fix:** Send `enquire_link` PDU every 5 minutes; handle `enquire_link_resp`

### HTTP API Port Offline
**Problem:** SMS sent via port 1, but port is unregistered
**Response:** `"error_code": 202` (accepted), but `result[0].port_status: 503`
**Behavior:** Gateway queues SMS; retried when port comes online

### Long SMS Delivery Delay
**Problem:** 3+ segment SMS takes 10-60 seconds to deliver
**Cause:** UDH concatenation overhead + carrier processing
**Expected:** Each segment sent separately (~5-8s each)

### Self-Signed HTTPS Certificate
**Problem:** TLS certificate validation fails
**Workaround:** Disable cert verification (Rust: `let client = Client::builder().danger_accept_invalid_certs(true).build()?;`)
**Production:** Request vendor to issue CA-signed cert or install locally trusted cert

---

## Support & Contact

**Dinstar Official:**
- Website: https://www.dinstar.com
- Support: support@dinstar.com
- Phone: +86 755 61919966

**Community:**
- GitHub: Search "dinstar-client", "dinstar-api", "dinstar-freepbx"
- Forums: Freepbx community, VoIP industry forums

**For This Gateway:**
- Docs: `/tmp/opencode/refs/dinstar/` (this directory)
- Fact Sheet: `DINSTAR_UC2000-VE_FACTS.md` (authoritative reference)

---

## Citation Format

When referencing these documents in your code or docs:

```
UC2000-VE HTTP API: Dinstar UC2000-VE/VF/VG GSM/CDMA/WCDMA VoIP Gateway User Manual 
  v3.3 (Firmware 02/04.23.13.01, Sept 2018), §4.7.1 Mobile Configuration, 
  downloaded Dec 15, 2026 from dinstar.ar

SMPP Support: Same source, confirmed "GSM gateway is SMPP server, it can connect 
  with SMPP client" with configurable listener port and credentials.

HTTP API v202011: Dinstar GSM Gateway HTTP API Manual v202011+, standard 
  JSON/HTTP protocol, documented at https://www.dinstar.com/resource-center/download/
```

---

## Disclaimer

This documentation collection is compiled from official Dinstar sources (2016-2024), datasheet, and open-source integrations. While every effort has been made to ensure accuracy, **this is not an official Dinstar publication**. For production deployments, verify all configurations with current firmware release notes and test thoroughly on actual hardware.

**UNKNOWNS:** See `DINSTAR_UC2000-VE_FACTS.md` §8 for complete list of unconfirmed specifications (SMPP version, max sessions, TLS cipher suites, etc.). Contact Dinstar support for authoritative clarification.

---

*Last Updated: 2026-12-15*  
*Author: Librarian AI*  
*Project: dinstar-smpp-gw*

