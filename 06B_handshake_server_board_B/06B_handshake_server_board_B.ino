// BASELINE handshake - Board B (responder / server). Upload this FIRST.
// Reads key and IDs from NVS (provision with 03A/03B first).
#include <WiFi.h>
#include <Preferences.h>
#include "mbedtls/cipher.h"
#include "mbedtls/cmac.h"

const char* SSID = "MEDNODE";
const char* PASS = "medpass123";
WiFiServer server(5000);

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

bool provisioned = false;

void setup() {
  Serial.begin(115200);
  delay(3000);

  provisioned = loadProvisioning();
  if (!provisioned) {
    Serial.println("ERROR: board not provisioned. Run 03B first.");
    return;
  }
  printHex("My ID   : ", MY_ID, 6);
  printHex("Peer ID : ", PEER_ID, 6);

  WiFi.mode(WIFI_AP);
  WiFi.softAP(SSID, PASS);
  server.begin();
  Serial.println("Board B ready. Waiting for Board A...");
}

void loop() {
  if (!provisioned) return;
  WiFiClient client = server.available();
  if (!client) return;

  Serial.println("--- Client connected ---");

  // Message 1: ID_A + N_A
  uint8_t m1[22];
  if (!readExact(client, m1, 22, 5000)) {
    Serial.println("FAILED: Message 1 not received");
    client.stop();
    return;
  }
  const uint8_t *idA = m1;
  const uint8_t *nA = m1 + 6;
  if (memcmp(idA, PEER_ID, 6) != 0) {
    Serial.println("REJECTED: unknown ID in Message 1");
    client.stop();
    return;
  }

  // Message 2: N_B + TAG_B
  uint8_t nB[16], tagB[16];
  esp_fill_random(nB, 16);
  makeTag(MY_ID, nA, nB, tagB);
  uint8_t m2[32];
  memcpy(m2, nB, 16);
  memcpy(m2 + 16, tagB, 16);
  client.write(m2, 32);

  // Message 3: TAG_A
  uint8_t m3[16];
  if (!readExact(client, m3, 16, 5000)) {
    Serial.println("FAILED: Message 3 not received");
    client.stop();
    return;
  }
  uint8_t expected[16];
  makeTag(PEER_ID, nB, nA, expected);   // ID_A + N_B + N_A

  if (tagsEqual(expected, m3)) Serial.println("AUTHENTICATED: Board A is genuine");
  else                         Serial.println("REJECTED: wrong tag from Board A");

  delay(100);
  client.stop();
  Serial.println("Waiting again...");
}
