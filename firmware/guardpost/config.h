#pragma once
#include <stdint.h>

// ---- Guard-post identity & gateway ----
#define NODE_ID          "guard-01"
#define SIGN_MODE_ECDSA  1 // 1 = ECDSA P-256 (mbedTLS), 0 = HMAC-SHA256 (Stage 1)
#define GATEWAY_URL      "http://192.168.29.246:8090/api/events"

// ---- Pins (ProofGrid Guard-post wiring, 3.3V ONLY for RC522) ----
// Avoids boot pins 0, 2, 12, 15 and input-only 34..39 for outputs.
constexpr uint8_t PIN_RC522_SS  = 5;
constexpr uint8_t PIN_RC522_RST = 16;
// SPI fixed pins on ESP32: SCK=18, MOSI=23, MISO=19
constexpr uint8_t LED_GREEN = 25;
constexpr uint8_t LED_RED   = 27;
constexpr uint8_t PIN_BUZ   = 14;

constexpr uint32_t HEARTBEAT_MS   = 10000;
constexpr uint8_t  EVENT_RING_CAP = 32;
