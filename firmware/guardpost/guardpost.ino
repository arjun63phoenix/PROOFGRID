// ProofGrid Guard-Post Firmware (ESP32 #2 + MFRC522 RFID + LEDs + Buzzer)
// Reads RFID tags, alternates check_in / check_out per authorized guard or emits unknown_tag,
// signs events with ECDSA P-256 (mbedTLS), and buffers in RAM if Gateway is offline.
// Note: common MIFARE Classic tags can be cloned; treated as weak physical identity.

#include <WiFi.h>
#include <HTTPClient.h>
#include <Preferences.h>
#include <SPI.h>
#include <MFRC522.h>
#include <time.h>

#include "mbedtls/sha256.h"
#include "mbedtls/pk.h"
#include "mbedtls/md.h"
#include "mbedtls/entropy.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/base64.h"

#include "config.h"
#include "secrets.h"

struct QueuedEvent {
  char body[384];
  char sig[160];
};
static QueuedEvent g_outQueue[EVENT_RING_CAP];
static uint8_t g_qHead = 0, g_qTail = 0;

static uint64_t g_seq = 0;
static Preferences g_prefs; // keeps g_seq across reboots
static uint32_t g_lastHbMs = 0;
static bool g_checkedIn[NUM_AUTHORIZED_TAGS] = {false};

static MFRC522 rfid(PIN_RC522_SS, PIN_RC522_RST);
static mbedtls_pk_context g_pk;
static mbedtls_entropy_context g_entropy;
static mbedtls_ctr_drbg_context g_ctrDrbg;
static bool g_cryptoReady = false;

static bool initCrypto() {
#if SIGN_MODE_ECDSA
  mbedtls_pk_init(&g_pk);
  mbedtls_entropy_init(&g_entropy);
  mbedtls_ctr_drbg_init(&g_ctrDrbg);
  const char* pers = "proofgrid-guardpost";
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
  if (next == g_qTail) g_qTail = (g_qTail + 1) % EVENT_RING_CAP;
  g_prefs.putULong64("seq", ++g_seq);
  time_t nowUnix = time(nullptr);
  QueuedEvent& qe = g_outQueue[g_qHead];
  snprintf(qe.body, sizeof(qe.body),
           "{\"v\":1,\"node\":\"%s\",\"seq\":%llu,\"type\":\"%s\",\"t_unix\":%ld,\"t_ms\":%lu,\"data\":%s}",
           NODE_ID, (unsigned long long)g_seq, type, (long)nowUnix, (unsigned long)millis(), dataJson);
  if (!signBody(qe.body, qe.sig, sizeof(qe.sig))) return;
  g_qHead = next;
}

static void flushQueue() {
  if (WiFi.status() != WL_CONNECTED) return;
  HTTPClient http;
  while (g_qTail != g_qHead) {
    QueuedEvent& qe = g_outQueue[g_qTail];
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

    if ((code >= 200 && code < 300) || code == 409) {
      g_qTail = (g_qTail + 1) % EVENT_RING_CAP;
    } else {
      break;
    }
  }
}

static void flashFeedback(bool accepted) {
  digitalWrite(accepted ? LED_GREEN : LED_RED, HIGH);
  digitalWrite(PIN_BUZ, HIGH);
  delay(accepted ? 150 : 450);
  digitalWrite(PIN_BUZ, LOW);
  delay(250);
  digitalWrite(accepted ? LED_GREEN : LED_RED, LOW);
}

void setup() {
  Serial.begin(115200);
  g_prefs.begin("proofgrid", false);
  g_seq = g_prefs.getULong64("seq", 0);
  pinMode(LED_GREEN, OUTPUT);
  pinMode(LED_RED, OUTPUT);
  pinMode(PIN_BUZ, OUTPUT);

  SPI.begin();
  rfid.PCD_Init();

  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  while (WiFi.status() != WL_CONNECTED) delay(250);
  configTime(0, 0, "pool.ntp.org", "time.nist.gov");
  g_cryptoReady = initCrypto();
}

void loop() {
  if (rfid.PICC_IsNewCardPresent() && rfid.PICC_ReadCardSerial()) {
    char uidHex[24] = {0};
    int pos = 0;
    for (byte i = 0; i < rfid.uid.size && pos + 2 < (int)sizeof(uidHex); i++) {
      pos += snprintf(uidHex + pos, sizeof(uidHex) - pos, "%02X", rfid.uid.uidByte[i]);
    }

    int found = -1;
    for (int i = 0; i < NUM_AUTHORIZED_TAGS; i++) {
      if (strcmp(uidHex, AUTHORIZED_TAGS[i]) == 0) {
        found = i;
        break;
      }
    }

    char data[128];
    if (found >= 0) {
      g_checkedIn[found] = !g_checkedIn[found];
      const char* evtType = g_checkedIn[found] ? "check_in" : "check_out";
      snprintf(data, sizeof(data), "{\"tag\":\"%s\",\"guard\":\"%s\"}", uidHex, GUARD_NAMES[found]);
      enqueueEvent(evtType, data);
      flashFeedback(true);
    } else {
      snprintf(data, sizeof(data), "{\"tag\":\"%s\"}", uidHex);
      enqueueEvent("unknown_tag", data);
      flashFeedback(false);
    }
    rfid.PICC_HaltA();
    rfid.PCD_StopCrypto1();
  }

  uint32_t nowMs = millis();
  if (nowMs - g_lastHbMs >= HEARTBEAT_MS) {
    enqueueEvent("heartbeat", "{\"state\":\"READY\"}");
    g_lastHbMs = nowMs;
  }

  flushQueue();
  delay(60);
}
