# ProofGrid Event & Key Specification

## Event Envelope
```json
{
  "body": "{\"v\":1,\"node\":\"sentinel-01\",\"seq\":1042,\"type\":\"deauth_alert\",\"t_unix\":1765800000,\"t_ms\":8123456,\"data\":{\"state\":\"ALERT\",\"count\":37,\"window_s\":5,\"channel\":6}}",
  "sig": "<base64 ASN.1 DER ECDSA P-256 (or HMAC-SHA256) signature of SHA-256(body)>"
}
```

Supported event types: `deauth_alert`, `spectrum_summary`, `heartbeat`, `check_in`, `check_out`, `unknown_tag`, and gateway-generated `gap`.

## Canonical Leaf Framing (RFC 6962)
`leaf_hash = SHA-256(0x00 || uint64_be(idx) || uint32_be(len(body)) || body || uint32_be(len(sig)) || sig || int64_be(rx_unix))`

## RaftKV Key Layout (GET / PUT / DELETE only)
- `dev:<node>` — JSON device record
- `dev:index` — JSON array of registered node IDs
- `last:<node>` — decimal uint64 last accepted `seq`
- `evt:<idx 12 digits>` — stored event JSON
- `idx:<node>:<seq 10 digits>` — global `idx`
- `head` — highest committed `idx`
- `ckpt:<size 12 digits>` — signed checkpoint JSON
- `ckpt:latest` — latest checkpoint size
- `inc:<id>` — incident JSON (`inc:count` and `inc:order:<12 digits>` for listing)
