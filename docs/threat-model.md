# ProofGrid Threat Model

See [README.md](../README.md#threat-model--honest-limitations) for the summary table.

## Security Boundaries
- **Trusted Computing Base during ingestion**: The local Gateway + majority (2/3) of RaftKV nodes.
- **Trusted Computing Base during offline verification**: Only `proofgrid-verify` binary + pinned public keys in `trust.json`. Even if the Gateway database or RaftKV cluster is later compromised or offline, a previously published checkpoint + inclusion proof prevents undetected retroactive tampering.
- **Localhost-only control plane**: `/api/devices`, `/api/chaos/kill`, and `/api/chaos/restart` enforce loopback source IPs and reject cross-site browser requests.
- **Hardware key hygiene**: ESP32 private keys live in flash via `secrets.h` (gitignored). Do not burn irreversible secure-boot or flash-encryption eFuses on single development boards.
