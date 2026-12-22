// ProofGrid Sentinel Firmware (ESP32 #1 + nRF24L01 + OLED + DHT11)
// Joins your Wi-Fi router, sniffs the router's channel in promiscuous mode,
// runs the EWMA + FSM detector, signs events with ECDSA P-256 (mbedTLS),
// and buffers unsent events in RAM when the Gateway is unreachable.

#include <WiFi.h>
#include <HTTPClient.h>
#include <Preferences.h>
#include <esp_wifi.h>
#include <Wire.h>
#include <Adafruit_GFX.h>
#include <Adafruit_SSD1306.h>
#include <RF24.h>
#include <DHT.h>
#include <time.h>
#include <atomic>

#include "mbedtls/sha256.h"
#include "mbedtls/pk.h"
#include "mbedtls/md.h"
#include "mbedtls/entropy.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/base64.h"

#include "config.h"
#include "ring.h"
#include "detect.h"
#include "secrets.h"

struct SniffEv { int8_t rssi; uint8_t ch; };
static Ring<SniffEv, 64> g_sniffRing;
static std::atomic<uint32_t> g_lost{0};

struct QueuedEvent {
  char body[384];
  char sig[160];
};
static QueuedEvent g_outQueue[EVENT_RING_CAP];
static uint8_t g_qHead = 0, g_qTail = 0;

static uint64_t g_seq = 0;
static Preferences g_prefs; // keeps g_seq across reboots
static uint8_t  g_routerCh = 6;
static uint8_t  g_lastWst = IDLE;
static float    g_lastTemp = 0.0f;
static bool     g_hasTemp = false;
static uint32_t g_lastDhtMs = 0;
static uint32_t g_lastHbMs = 0;

static Adafruit_SSD1306 display(OLED_W, OLED_H, &Wire, -1);
static RF24 rf(PIN_CE, PIN_CSN);
static DHT dht(PIN_DHT, DHT11);

static mbedtls_pk_context g_pk;
static mbedtls_entropy_context g_entropy;
static mbedtls_ctr_drbg_context g_ctrDrbg;
static bool g_cryptoReady = false;

static const char* stateName(uint8_t s) {
  switch (s) {
    case IDLE: return "IDLE";
    case SUSPECT: return "SUSPECT";
    case ALERT: return "ALERT";
    case COOL: return "COOLDOWN";
    default: return "IDLE";
  }
}

static void IRAM_ATTR onSniff(void* buf, wifi_promiscuous_pkt_type_t type) {
  if (type != WIFI_PKT_MGMT) return;
  const wifi_promiscuous_pkt_t* p = (const wifi_promiscuous_pkt_t*)buf;
  if (p->rx_ctrl.sig_len < 24) return;
  uint8_t fc = p->payload[0]; // 0xC0 deauth, 0xA0 disassoc
  if (fc != 0xC0 && fc != 0xA0) return;
  if (!g_sniffRing.push(SniffEv{(int8_t)p->rx_ctrl.rssi, (uint8_t)p->rx_ctrl.channel})) {
    g_lost++;
  }
}

static bool initCrypto() {
#if SIGN_MODE_ECDSA
  mbedtls_pk_init(&g_pk);
  mbedtls_entropy_init(&g_entropy);
  mbedtls_ctr_drbg_init(&g_ctrDrbg);
  const char* pers = "proofgrid-sentinel";
  if (mbedtls_ctr_drbg_seed(&g_ctrDrbg, mbedtls_entropy_func, &g_entropy,
                            (const unsigned char*)pers, strlen(pers)) != 0) {
    return false;
  }
  if (mbedtls_pk_parse_key(&g_pk, (const unsigned char*)DEVICE_PRIV_KEY_PEM,
                           strlen(DEVICE_PRIV_KEY_PEM) + 1, nullptr, 0,
                           mbedtls_ctr_drbg_random, &g_ctrDrbg) != 0) {
    return false;
  }
#endif
  return true;
}

static bool signBody(const char* body, char* sigOut, size_t sigCap) {
  uint8_t digest[32];
  mbedtls_sha256_context ctx;
  mbedtls_sha256_init(&ctx);
  mbedtls_sha256_starts(&ctx, 0);
  mbedtls_sha256_update(&ctx, (const unsigned char*)body, strlen(body));
  mbedtls_sha256_finish(&ctx, digest);
  mbedtls_sha256_free(&ctx);

#if SIGN_MODE_ECDSA
  if (!g_cryptoReady) return false;
  unsigned char derSig[128];
  size_t derLen = 0;
  if (mbedtls_pk_sign(&g_pk, MBEDTLS_MD_SHA256, digest, sizeof(digest),
                      derSig, sizeof(derSig), &derLen,
                      mbedtls_ctr_drbg_random, &g_ctrDrbg) != 0) {
    return false;
  }
  size_t b64Len = 0;
  return mbedtls_base64_encode((unsigned char*)sigOut, sigCap, &b64Len, derSig, derLen) == 0;
#else
  unsigned char keyBuf[64];
  size_t keyLen = 0;
  if (mbedtls_base64_decode(keyBuf, sizeof(keyBuf), &keyLen,
                            (const unsigned char*)DEVICE_HMAC_SECRET_B64,
                            strlen(DEVICE_HMAC_SECRET_B64)) != 0) {
    return false;
  }
  unsigned char mac[32];
  if (mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
                      keyBuf, keyLen, digest, sizeof(digest), mac) != 0) {
    return false;
  }
  size_t b64Len = 0;
  return mbedtls_base64_encode((unsigned char*)sigOut, sigCap, &b64Len, mac, sizeof(mac)) == 0;
#endif
}

static void enqueueEvent(const char* type, const char* dataJson) {
  uint8_t next = (g_qHead + 1) % EVENT_RING_CAP;
  if (next == g_qTail) {
    // Drop oldest if buffer is full while gateway is down
    g_qTail = (g_qTail + 1) % EVENT_RING_CAP;
  }
  g_prefs.putULong64("seq", ++g_seq);
  time_t nowUnix = time(nullptr);
  QueuedEvent& qe = g_outQueue[g_qHead];
  snprintf(qe.body, sizeof(qe.body),
           "{\"v\":1,\"node\":\"%s\",\"seq\":%llu,\"type\":\"%s\",\"t_unix\":%ld,\"t_ms\":%lu,\"data\":%s}",
           NODE_ID, (unsigned long long)g_seq, type, (long)nowUnix, (unsigned long)millis(), dataJson);
  if (!signBody(qe.body, qe.sig, sizeof(qe.sig))) {
    Serial.println("[sentinel] signBody failed");
    return;
  }
  g_qHead = next;
}

static void flushQueue() {
  if (WiFi.status() != WL_CONNECTED) return;
  HTTPClient http;
  while (g_qTail != g_qHead) {
    QueuedEvent& qe = g_outQueue[g_qTail];
    // Escape quotes inside body string for {"body":"...","sig":"..."}
    String escapedBody;
    escapedBody.reserve(strlen(qe.body) + 48);
    for (const char* p = qe.body; *p; p++) {
      if (*p == '"' || *p == '\\') escapedBody += '\\';
      escapedBody += *p;
    }
    String payload = String("{\"body\":\"") + escapedBody + "\",\"sig\":\"" + qe.sig + "\"}";

    http.begin(GATEWAY_URL);
    http.setTimeout(2500);
    http.addHeader("Content-Type", "application/json");
    int code = http.POST(payload);
    http.end();

    if (code >= 200 && code < 300) {
      g_qTail = (g_qTail + 1) % EVENT_RING_CAP;
    } else if (code == 409) {
      // Already accepted previously
      g_qTail = (g_qTail + 1) % EVENT_RING_CAP;
    } else {
      break; // Gateway unreachable; preserve order and retry next loop
    }
  }
}

static void updateIndicators(uint8_t st) {
  digitalWrite(LED_GREEN, st == IDLE ? HIGH : LOW);
  digitalWrite(LED_YELLOW, (st == SUSPECT || st == COOL) ? HIGH : LOW);
  digitalWrite(LED_RED, st == ALERT ? HIGH : LOW);
  digitalWrite(PIN_BUZ, st == ALERT ? HIGH : LOW);

  display.clearDisplay();
  display.setTextSize(1);
  display.setTextColor(SSD1306_WHITE);
  display.setCursor(0, 0);
  display.printf("ProofGrid %s\n", NODE_ID);
  display.printf("State: %s (Ch %u)\n", stateName(st), g_routerCh);
  display.printf("Seq: %llu\n", (unsigned long long)g_seq);
  if (g_hasTemp) display.printf("Temp: %.1f C\n", g_lastTemp);
  display.display();
}

void setup() {
  Serial.begin(115200);
  g_prefs.begin("proofgrid", false);
  g_seq = g_prefs.getULong64("seq", 0);
  pinMode(LED_GREEN, OUTPUT);
  pinMode(LED_YELLOW, OUTPUT);
  pinMode(LED_RED, OUTPUT);
  pinMode(PIN_BUZ, OUTPUT);
  pinMode(PIN_BTN1, INPUT_PULLUP);

  Wire.begin(PIN_SDA, PIN_SCL);
  display.begin(SSD1306_SWITCHCAPVCC, 0x3C);
  dht.begin();
  rf.begin();
  rf.setAutoAck(false);
  rf.setDataRate(RF24_1MBPS);

  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  while (WiFi.status() != WL_CONNECTED) {
    delay(250);
  }
  g_routerCh = (uint8_t)WiFi.channel();
  configTime(0, 0, "pool.ntp.org", "time.nist.gov");

  g_cryptoReady = initCrypto();

  // Sniff the router's channel while staying connected
  esp_wifi_set_promiscuous_rx_cb(&onSniff);
  esp_wifi_set_promiscuous(true);
  esp_wifi_set_channel(g_routerCh, WIFI_SECOND_CHAN_NONE);

  updateIndicators(IDLE);
}

void loop() {
  static Ewma ewma;
  static Fsm fsm;

  delay(DWELL_MS);
  uint32_t count = 0;
  SniffEv ev;
  while (g_sniffRing.pop(ev)) count++;
  count += g_lost.exchange(0);

  float z = ewma.step((float)count, 1.0f, Z_THR, fsm.s != IDLE);
  uint8_t st = fsm.step(z >= Z_THR);

  if (st != g_lastWst) {
    char data[128];
    snprintf(data, sizeof(data),
             "{\"state\":\"%s\",\"count\":%lu,\"window_s\":1,\"channel\":%u}",
             stateName(st), (unsigned long)count, g_routerCh);
    enqueueEvent("deauth_alert", data);
    g_lastWst = st;
  }

  // Run nRF24 scan between Wi-Fi windows
  uint16_t hits = 0;
  for (uint8_t s = 0; s < 4; s++) {
    for (uint8_t c = 0; c < 126; c++) {
      rf.setChannel(c);
      rf.startListening();
      delayMicroseconds(130);
      rf.stopListening();
      hits += rf.testRPD();
    }
  }
  float occ = 100.0f * hits / (126.0f * 4.0f);

  uint32_t nowMs = millis();
  if (nowMs - g_lastDhtMs >= DHT_INTERVAL_MS && st != ALERT) {
    float t = dht.readTemperature();
    if (!isnan(t)) {
      g_lastTemp = t;
      g_hasTemp = true;
    }
    g_lastDhtMs = nowMs;
  }

  if (nowMs - g_lastHbMs >= HEARTBEAT_MS) {
    char data[128];
    snprintf(data, sizeof(data),
             "{\"state\":\"%s\",\"temp_c\":%.1f,\"occ_pct\":%.1f}",
             stateName(st), g_hasTemp ? g_lastTemp : 0.0f, occ);
    enqueueEvent("heartbeat", data);
    g_lastHbMs = nowMs;
  }

  updateIndicators(st);
  flushQueue();
}
