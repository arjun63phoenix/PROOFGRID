# ProofGrid Architecture

## System Data Flow
1. **Sensors (`firmware/sentinel`, `firmware/guardpost`, or `simulator`)** construct a compact JSON string `body`, compute `SHA-256(body)`, sign with ECDSA P-256 (or HMAC-SHA256 in Stage 1), and POST `{"body":"...","sig":"..."}` to `/api/events`.
2. **Gateway (`gateway/`)**:
   - Validates schema, device registration (`dev:<node>`), and signature over the exact untouched `body` string.
   - Enforces `seq > last:<node>`; records a gateway-signed `gap` event if `seq > last + 1`.
   - Compares `t_unix` against `rx_unix` and flags clock skew (`|skew| > 180s`) without trusting `t_unix` for ordering.
   - Writes to 3-node **RaftKV** in crash-safe order: `evt:<idx>` -> `idx:<node>:<seq>` -> `last:<node>` -> `head`.
   - Appends `SHA-256(0x00 || canonical_record_bytes)` to the RFC 6962 Merkle tree and signs an Ed25519 checkpoint every 50 events or 60 seconds.
3. **Correlator (`correlator/`)** evaluates three explainable rules (`attack_during_access`, `silent_node`, `repeated_unknown_tags`) and persists incidents (`inc:<id>`) referencing event `idx` numbers.
4. **Offline Verifier (`verifier/`, `cmd/proofgrid-verify`)** verifies exported `bundle.json` files offline against `trust.json` using only Go standard library packages.
