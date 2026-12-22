#pragma once
#include <stdint.h>

// ---- Sentinel node identity & gateway ----
#define NODE_ID          "sentinel-01"
#define SIGN_MODE_ECDSA  1 // 1 = ECDSA P-256 (mbedTLS, final), 0 = HMAC-SHA256 (Stage 1)
#define GATEWAY_URL      "http://192.168.29.246:8090/api/events"

// ---- Pins (RF-Sentinel wiring, 3.3V ONLY for nRF24 & OLED) ----
constexpr uint8_t PIN_SDA  = 21, PIN_SCL = 22; // OLED I2C (0x3C)
constexpr uint8_t PIN_CE   = 4,  PIN_CSN = 5;  // nRF24L01 (SCK18 MISO19 MOSI23)
constexpr uint8_t PIN_DHT  = 33;               // DHT11 data (per ProofGrid wiring plan; 27 in v3 standalone)
constexpr uint8_t PIN_BUZ  = 14;               // Active buzzer
constexpr uint8_t PIN_BTN1 = 32;               // Push button to GND (INPUT_PULLUP)
constexpr uint8_t LED_GREEN = 25, LED_YELLOW = 26, LED_RED = 27;

// ---- Display ----
constexpr uint8_t OLED_W = 128, OLED_H = 64;

// ---- Detector & telemetry intervals ----
constexpr uint8_t  SWEEPS            = 16;
constexpr uint16_t DWELL_MS          = 1000;   // Stay on router's Wi-Fi channel for 1s windows
constexpr float    Z_THR             = 4.0f;
constexpr uint32_t HEARTBEAT_MS      = 10000;  // 10s heartbeat with DHT11 temp
constexpr uint32_t DHT_INTERVAL_MS   = 30000;
constexpr uint8_t  EVENT_RING_CAP    = 32;     // RAM ring buffer for gateway disconnects
