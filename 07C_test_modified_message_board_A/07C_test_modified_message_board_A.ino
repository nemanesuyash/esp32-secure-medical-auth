// SECURITY TEST 3 - modified message. Upload to Board A TWICE: TEST_MODE 1, then TEST_MODE 2.
// Board B keeps running 06B.

#define TEST_MODE 1     // 1 = tamper Message 2 (A should reject)
                        // 2 = tamper Message 3 (B should reject)

#include <WiFi.h>
#include <Preferences.h>
#include "mbedtls/cipher.h"
#include "mbedtls/cmac.h"

const char* SSID = "MEDNODE";
const char* PASS = "medpass123";
const char* HOST = "192.168.4.1";
const uint16_t PORT = 5000;

Preferences prefs;
uint8_t K[16], MY_ID[6], PEER_ID[6];

void printHex(const char *label, const uint8_t *d, int n) {
  Serial.print(label);
  for (int i = 0; i < n; i++) {
    if (d[i] < 16) Serial.print("0");
    Serial.print(d[i], HEX);
  }
  Serial.println();
}

bool loadProvisioning() {
  prefs.begin("node", true);
  size_t a = prefs.getBytes("key", K, 16);
  size_t b = prefs.getBytes("myid", MY_ID, 6);
  size_t c = prefs.getBytes("peer", PEER_ID, 6);
  prefs.end();
  return a == 16 && b == 6 && c == 6;
}

// tag = CMAC(K, id + n1 + n2)
bool makeTag(const uint8_t *id, const uint8_t *n1, const uint8_t *n2, uint8_t *tag) {
  uint8_t msg[38];
  memcpy(msg, id, 6);
  memcpy(msg + 6, n1, 16);
  memcpy(msg + 22, n2, 16);
  const mbedtls_cipher_info_t *info =
      mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_128_ECB);
  return mbedtls_cipher_cmac(info, K, 128, msg, sizeof(msg), tag) == 0;
}

bool tagsEqual(const uint8_t *x, const uint8_t *y) {
  uint8_t diff = 0;
  for (int i = 0; i < 16; i++) diff |= x[i] ^ y[i];
  return diff == 0;
}

bool readExact(WiFiClient &c, uint8_t *buf, size_t n, uint32_t timeoutMs) {
  size_t got = 0;
  unsigned long t = millis();
  while (got < n && millis() - t < timeoutMs) {
    if (c.available()) buf[got++] = c.read();
    else if (!c.connected()) break;
    else delay(1);
  }
  return got == n;
}

void setup() {
  Serial.begin(115200);
  delay(3000);

  if (!loadProvisioning()) {
    Serial.println("ERROR: board not provisioned. Run 03A first.");
    return;
  }
  Serial.print("TEST 3: modified message, TEST_MODE = ");
  Serial.println(TEST_MODE);

  WiFi.mode(WIFI_STA);
  WiFi.begin(SSID, PASS);
  Serial.print("Joining Wi-Fi");
  int tries = 0;
  while (WiFi.status() != WL_CONNECTED && tries < 40) {
    delay(500);
    Serial.print(".");
    tries++;
  }
  Serial.println();
  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("Wi-Fi FAILED: is Board B running the matching server program?");
    return;
  }

  WiFiClient client;
  if (!client.connect(HOST, PORT)) {
    Serial.println("TCP connect FAILED");
    return;
  }

  // Message 1: ID_A + N_A
  uint8_t nA[16];
  esp_fill_random(nA, 16);
  uint8_t m1[22];
  memcpy(m1, MY_ID, 6);
  memcpy(m1 + 6, nA, 16);
  client.write(m1, 22);

  // Message 2: N_B + TAG_B
  uint8_t m2[32];
  if (!readExact(client, m2, 32, 5000)) {
    Serial.println("FAILED: Message 2 not received");
    client.stop();
    return;
  }

#if TEST_MODE == 1
  m2[0] ^= 0x01;    // TEST: flip one bit of N_B, as if changed in transit
  Serial.println("Message 2 tampered: one bit of N_B flipped");
#endif

  const uint8_t *nB = m2;
  const uint8_t *tagB = m2 + 16;
  uint8_t expected[16];
  makeTag(PEER_ID, nA, nB, expected);
  if (!tagsEqual(expected, tagB)) {
    Serial.println("RESULT: REJECTED - Message 2 was modified (test passed)");
    client.stop();
    return;
  }

  // Message 3: TAG_A
  uint8_t tagA[16];
  makeTag(MY_ID, nB, nA, tagA);

#if TEST_MODE == 2
  tagA[0] ^= 0x01;  // TEST: flip one bit of TAG_A before sending
  Serial.println("Message 3 tampered: one bit of TAG_A flipped");
#endif

  client.write(tagA, 16);
  Serial.println("Message 3 sent. Check Board B's Serial Monitor.");
  delay(200);
  client.stop();
}

void loop() {}
