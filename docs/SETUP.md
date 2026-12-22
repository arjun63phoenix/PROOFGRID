# ProofGrid: Wiring and Workflow

The boards are not wired to each other. Each one sends signed events to the laptop over Wi-Fi.

    Sentinel ESP32 ----\                      /-> RaftKV (3 copies)
                        >-- Wi-Fi --> Gateway --> Merkle log --> Dashboard
    Guard-post ESP32 --/    (or simulator)    \-> Correlator --> Incident --> bundle --> verifier

## Sentinel wiring (ESP32 #1)

Unplug USB while wiring. Connect all GND pins to one breadboard rail.

| Part | Part pin -> ESP32 |
|---|---|
| OLED | VCC->3V3, GND->GND, SDA->21, SCL->22 |
| nRF24L01 | VCC->3V3 (never 5V), GND->GND, CE->4, CSN->5, SCK->18, MOSI->23, MISO->19 |
| 470uF capacitor | across nRF24 VCC and GND, striped leg to GND |
| DHT11 | VCC->3V3, GND->GND, DATA->33 |
| Active buzzer | + ->14, - ->GND |
| Green / yellow / red LED | GPIO 25 / 26 / 27 -> 220-330 ohm -> long leg; short leg->GND |

The button on GPIO 32 is defined in the code but does nothing, so you can leave it out.

## Guard-post wiring (ESP32 #2, optional)

| Part | Part pin -> ESP32 |
|---|---|
| RC522 | 3.3V->3V3, GND->GND, RST->16, SDA->5, SCK->18, MOSI->23, MISO->19 |
| Green / red LED | GPIO 25 / 27 -> 220-330 ohm -> LED -> GND |
| Active buzzer | + ->14, - ->GND |

Without the second board, the simulator stands in for it.

## Run it (Windows)

1. Install Go (1.22+), Arduino IDE 2, and the **esp32 board package 3.x**.
   Libraries: Adafruit SSD1306, Adafruit GFX, RF24, DHT sensor library, MFRC522.
2. In the project folder: `powershell -ExecutionPolicy Bypass -File .\scripts\build.ps1`
3. Start: `.\bin\gateway.exe -manage-raft -listen 0.0.0.0:8090`
   The default 127.0.0.1 address is unreachable from an ESP32. Allow it in Windows Firewall
   for private networks only. Others on that network can read the dashboard.
4. Open http://127.0.0.1:8090
5. Run `ipconfig` and put your IPv4 address in `GATEWAY_URL` in each `config.h`.
6. Copy `secrets.h.example` to `secrets.h`. Add your 2.4 GHz Wi-Fi name and password, and paste
   the key from `keys\sentinel-01.key` (guard: `keys\guard-01.key`), keeping `\n` after each line.
7. Upload, then check the Nodes tab.
8. No hardware needed for this: `.\bin\simulator.exe -nodes 10 -events 10 -scenario demo`
9. Incidents tab -> Export bundle. Then, with the gateway still running:
   `.\bin\tools.exe trust --out trust.json`
   (`data\trust.json` is written at startup and lacks simulator nodes.)
10. `.\bin\proofgrid-verify.exe --trust trust.json bundle-inc-000001.json`

Test tampering by editing text inside an event `body`. The verifier does not yet protect the
incident title or severity, and it does not notice events removed from a bundle.

## If something fails

| Symptom | Check |
|---|---|
| OLED stays blank | Board is waiting for Wi-Fi, or SDA/SCL are swapped |
| No events arrive | `-listen 0.0.0.0:8090`, firewall, IP in `config.h`, same network |
| 401 or 403 | Key in `secrets.h` does not match `keys\` |
| 409 after erasing flash | Stop the gateway and delete `data\` (this clears the stored evidence) |
