// Energy/time estimate v2 - Board A (initiator). Upload SECOND, then press EN.
#include <WiFi.h>
#include <Preferences.h>
#include "mbedtls/cipher.h"
#include "mbedtls/cmac.h"

const char* SSID = "MEDNODE";
const char* PASS = "medpass123";
const char* HOST = "192.168.4.1";
const uint16_t PORT = 5000;

#define RUNS 10

// Assumed values for the energy estimate (same on both boards, do not change between tests)
const double V_SUPPLY = 3.3;   // volts
const double I_TX = 0.240;     // amps while transmitting (upper limit)
const double I_RX = 0.100;     // amps while radio is on and receiving/listening

Preferences prefs;
uint8_t K[16], MY_ID[6], PEER_ID[6];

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
    else yield();
  }
  return got == n;
}

double medianOf(const uint32_t *src, int n) {
  uint32_t t[RUNS];
  for (int i = 0; i < n; i++) t[i] = src[i];
  for (int i = 1; i < n; i++) {
    uint32_t v = t[i];
    int j = i - 1;
    while (j >= 0 && t[j] > v) { t[j + 1] = t[j]; j--; }
    t[j + 1] = v;
  }
  if (n % 2) return t[n / 2];
  return (t[n / 2 - 1] + t[n / 2]) / 2.0;
}

uint32_t minOf(const uint32_t *s, int n) { uint32_t m = s[0]; for (int i = 1; i < n; i++) if (s[i] < m) m = s[i]; return m; }
uint32_t maxOf(const uint32_t *s, int n) { uint32_t m = s[0]; for (int i = 1; i < n; i++) if (s[i] > m) m = s[i]; return m; }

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

  WiFi.setSleep(false);
  WiFi.setTxPower(WIFI_POWER_11dBm);
  Serial.print("TX power setting: ");
  Serial.println(WiFi.getTxPower());

  double sumTotal = 0, sumCpu = 0, sumTx = 0, sumWait = 0;
  uint32_t totals[RUNS];
  int good = 0;

  for (int r = 1; r <= RUNS; r++) {
    WiFiClient client;
    if (!client.connect(HOST, PORT)) {
      Serial.println("TCP connect FAILED");
      delay(1000);
      continue;
    }
    client.setNoDelay(true);

    uint32_t cpuUs = 0, txUs = 0, waitUs = 0, a;
    uint8_t nA[16], m1[22], m2[32], expected[16], tagA[16];

    uint32_t t0 = micros();                      // handshake timer starts

    a = micros();
    esp_fill_random(nA, 16);
    memcpy(m1, MY_ID, 6);
    memcpy(m1 + 6, nA, 16);
    cpuUs += micros() - a;

    a = micros();
    client.write(m1, 22);                        // Message 1
    txUs += micros() - a;

    a = micros();
    bool got = readExact(client, m2, 32, 5000);  // wait for Message 2
    waitUs += micros() - a;
    if (!got) {
      Serial.println("FAILED: Message 2 not received");
      client.stop();
      delay(1000);
      continue;
    }

    a = micros();
    makeTag(PEER_ID, nA, m2, expected);
    bool genuine = tagsEqual(expected, m2 + 16);
    if (genuine) makeTag(MY_ID, m2, nA, tagA);
    cpuUs += micros() - a;
    if (!genuine) {
      Serial.println("REJECTED: wrong tag from Board B");
      client.stop();
      delay(1000);
      continue;
    }

    a = micros();
    client.write(tagA, 16);                      // Message 3
    txUs += micros() - a;

    uint32_t totalUs = micros() - t0;            // handshake timer stops

    delay(100);
    client.stop();

    totals[good] = totalUs;
    good++;
    sumTotal += totalUs;
    sumCpu += cpuUs;
    sumTx += txUs;
    sumWait += waitUs;

    Serial.printf("Run %d: total=%lu us  cpu=%lu us  tx=%lu us  wait=%lu us\n",
                  r, (unsigned long)totalUs, (unsigned long)cpuUs,
                  (unsigned long)txUs, (unsigned long)waitUs);
    delay(1000);
  }

  if (good == 0) {
    Serial.println("No successful runs.");
    return;
  }

  double avgTotal = sumTotal / good;
  double avgCpu = sumCpu / good;
  double avgTx = sumTx / good;
  double avgWait = sumWait / good;
  double avgOther = avgTotal - avgCpu - avgTx - avgWait;
  double med = medianOf(totals, good);

  double tTx = avgTx * 1e-6;
  double eFullMean = V_SUPPLY * (I_TX * tTx + I_RX * (avgTotal * 1e-6 - tTx));
  double eFullMed  = V_SUPPLY * (I_TX * tTx + I_RX * (med * 1e-6 - tTx));
  double eMarg     = V_SUPPLY * (I_TX - I_RX) * tTx;

  Serial.println("===== BOARD A AVERAGES (09A) =====");
  Serial.printf("Successful runs  : %d of %d\n", good, RUNS);
  Serial.printf("Total time mean  : %.1f us\n", avgTotal);
  Serial.printf("Total time median: %.1f us\n", med);
  Serial.printf("Total time min   : %lu us\n", (unsigned long)minOf(totals, good));
  Serial.printf("Total time max   : %lu us\n", (unsigned long)maxOf(totals, good));
  Serial.printf("CPU time         : %.1f us\n", avgCpu);
  Serial.printf("TX time          : %.1f us\n", avgTx);
  Serial.printf("Wait time        : %.1f us\n", avgWait);
  Serial.printf("Other            : %.1f us\n", avgOther);
  Serial.print("Energy, full window, mean total (mJ)  : ");
  Serial.println(eFullMean * 1000.0, 3);
  Serial.print("Energy, full window, median total (mJ): ");
  Serial.println(eFullMed * 1000.0, 3);
  Serial.print("Energy, marginal TX only (mJ)         : ");
  Serial.println(eMarg * 1000.0, 3);
}

void loop() {}
