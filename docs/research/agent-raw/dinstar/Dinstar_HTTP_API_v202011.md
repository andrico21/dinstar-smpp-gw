# Dinstar GSM Gateway HTTP API v202011

**Source:** From official Dinstar documentation and open source implementations (dinstar-client, dinstar-api)

## Overview

- **Base Protocol:** HTTP/HTTPS
- **Authentication:** HTTP Digest or HTTP Basic Auth (per gateway credentials)
- **Port:** Configurable, typically 80 (HTTP) or 443 (HTTPS)
- **Data Format:** JSON
- **Encoding Support:**
  - GSM 7-bit: 160 chars per SMS
  - UCS2 (Unicode): 70 chars per SMS
  - Concatenated SMS: Automatic splitting for long messages

## API Endpoints

### 1. Send SMS
```
POST /api/send_sms
```
**Parameters:**
- `text` (string): SMS content, supports #param# placeholders
- `param` (array of objects): 
  - `number`: recipient phone (up to 24 bytes)
  - `text_param` (array): replacements for #param#
  - `user_id` (integer): correlate with result queries
- `port` (array of integers): port numbers 0-31 (optional, default all)
- `encoding` (string): "unicode" or "gsm-7bit" (default: "unicode")
- `request_status_report` (boolean): request delivery status (default: true)

**Response:**
- `error_code`: 202 (accepted), 400 (format error), 413 (too many), 500 (error)
- `sms_in_queue`: number waiting
- `task_id`: for cancellation

### 2. Query SMS Result
```
POST /api/query_sms_result
```
**Parameters:**
- `number` (array): phone numbers (max 32)
- `port` (array): port numbers (0-31)
- `time_after`, `time_before` (string): "YYYY-MM-DD HH:MM:SS"
- `user_id` (array): to filter by user_id

**Response:** Results include:
- `port`: sending port
- `number`: recipient
- `user_id`: correlate ID
- `time`: send timestamp
- `status`: FAILED, SENDING, SENT_OK, DELIVERED
- `count`: SMS segments
- `succ_count`: successfully sent segments
- `ref_id`: reference for delivery status (0-255)

### 3. Query SMS Delivery Status
```
POST /api/query_sms_deliver_status
```
**Returns:** Delivery confirmation with:
- `status_code`: 0 (delivered), 32-63 (temporary error), 64-255 (permanent error)

### 4. Receive SMS (Incoming)
```
GET /api/query_incoming_sms
```
**Parameters:**
- `incoming_sms_id` (integer): filter by ID >= this value
- `flag` (string): "unread" (default), "read", "all"
- `port` (array): filter by port(s)

**Response:** SMS array including:
- `incoming_sms_id`: message ID
- `port`: receiving port
- `number`: sender phone
- `smsc`: SMS center number
- `timestamp`: receive time
- `text`: message content

### 5. Query SMS Queue
```
GET /api/query_sms_in_queue
```
**Returns:** `in_queue` (number of pending SMS)

### 6. Send USSD
```
POST /api/send_ussd
```

### 7. Query USSD Reply
```
GET /api/query_ussd_reply
```

### 8. Stop SMS
```
GET /api/stop_sms?task_id=<id>
```

### 9. CDR (Call Detail Record)
Supported via API for traffic analysis.

### 10. Port Information
Get current port status (slot, signal, GPRS, call state).

## Push Event Webhooks

Gateway can push results back to your server:
- SMS results: JSON array in body
- Delivery status: JSON array in body
- Incoming SMS: JSON array in body

## Important Notes

- **Status Codes:** Gateway accepts with 202, actual result is in response body
- **Port Mapping:** Ports 0-31, only valid ports send (e.g., UC2000-VE-4G has 4 ports: 0-3)
- **Long SMS:** Automatically split with UDH or SAR (Segment Approval Requirement) TLVs
- **Encoding:** Default Unicode; GSM 7-bit for ASCII-only messages
- **TLS:** Self-signed certificate by default; most clients disable verification
- **Rate:** ~5-8 seconds per SMS in normal conditions

