# ProofGrid

Signed, tamper-evident logs for wireless and physical security events, checkable offline.

Two ESP32 nodes (a Wi-Fi deauth detector and an RFID access reader) sign events and send them
to a Go gateway. The gateway stores them in a 3-node Raft key-value store, adds them to an
RFC 6962 Merkle log, correlates them into incidents and serves a live dashboard.

    ESP32 sensors / simulator -> Gateway -> RaftKV (3 nodes) + Merkle log
                                    |-> Correlator -> Dashboard -> Evidence bundle -> Offline verifier

## Features
- ECDSA P-256 device signatures and Ed25519 signed checkpoints
- Replay rejection and recorded sequence gaps
- Crash recovery and leader failover
- Offline verification of exported events
- Fleet simulator, so no hardware is needed to try it

## Quick start (Windows)

    powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1
    .\bin\gateway.exe -manage-raft
    .\bin\simulator.exe -nodes 10 -events 10 -scenario demo    # second terminal

Open http://127.0.0.1:8090. Export a bundle from the Incidents tab, then:

    .\bin\tools.exe trust --out trust.json
    .\bin\proofgrid-verify.exe --trust trust.json bundle-inc-000001.json

Hardware wiring and setup: [docs/SETUP.md](docs/SETUP.md). Design: [docs/architecture.md](docs/architecture.md).

## Tests

    go test ./...
    cd raftkv && go test ./...

## Limitations
- The verifier checks each event, but not the incident title or severity, and it does not
  detect events removed from an exported bundle.
- A compromised device or stolen key can sign false data.
- MIFARE Classic RFID tags can be cloned.
- A single gateway orders events. Local traffic is HTTP, without encryption.

Only monitor networks you own or are authorised to test.

## License
MIT
