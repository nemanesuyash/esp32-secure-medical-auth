// SECURITY TEST 2 - replay attack. Upload to Board A; Board B keeps running 06B.
// Expected on A: two different N_B lines. Expected on B: AUTHENTICATED once, then REJECTED.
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

  uint8_t recM1[22], recTagA[16], nB1[16];

  // ---------- SESSION 1: genuine handshake, messages are recorded ----------
  Serial.println("--- Session 1: genuine handshake ---");
  {
    WiFiClient client;
    if (!client.connect(HOST, PORT)) { Serial.println("TCP connect FAILED"); return; }

    uint8_t nA[16];
    esp_fill_random(nA, 16);
    memcpy(recM1, MY_ID, 6);
    memcpy(recM1 + 6, nA, 16);
    client.write(recM1, 22);

    uint8_t m2[32];
    if (!readExact(client, m2, 32, 5000)) { Serial.println("FAILED: Message 2 not received"); client.stop(); return; }
    memcpy(nB1, m2, 16);
    uint8_t expected[16];
    makeTag(PEER_ID, nA, m2, expected);
    if (!tagsEqual(expected, m2 + 16)) { Serial.println("Session 1 REJECTED B"); client.stop(); return; }

    makeTag(MY_ID, m2, nA, recTagA);     // TAG_A is recorded
    client.write(recTagA, 16);
    Serial.println("Session 1: AUTHENTICATED (Message 1 and TAG_A recorded)");
    delay(200);
    client.stop();
  }

  delay(1500);   // let Board B finish and wait again

  // ---------- SESSION 2: replay the recorded messages ----------
  Serial.println("--- Session 2: replaying recorded messages ---");
  {
    WiFiClient client;
    if (!client.connect(HOST, PORT)) { Serial.println("TCP connect FAILED"); return; }

    client.write(recM1, 22);             // replayed Message 1

    uint8_t m2[32];
    if (!readExact(client, m2, 32, 5000)) { Serial.println("FAILED: Message 2 not received"); client.stop(); return; }

    printHex("N_B session 1: ", nB1, 16);
    printHex("N_B session 2: ", m2, 16);   // should be different

    client.write(recTagA, 16);           // replayed (old) TAG_A
    Serial.println("Replay sent. Now check Board B's Serial Monitor.");
    delay(200);
    client.stop();
  }
}

void loop() {}
