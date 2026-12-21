// Energy/time estimate v2 - Board B (responder). TCP no-delay + yield + median/min/max + marginal energy.
// Upload FIRST, keep its Serial Monitor open.
#include <WiFi.h>
#include <Preferences.h>
#include "mbedtls/cipher.h"
#include "mbedtls/cmac.h"

const char* SSID = "MEDNODE";
const char* PASS = "medpass123";
WiFiServer server(5000);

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

bool provisioned = false;

double sumCpu = 0, sumTx = 0, sumWait1 = 0, sumWait3 = 0, sumTotal = 0;
uint32_t totals[RUNS];
int good = 0;
char summary[800];
bool haveSummary = false;
unsigned long lastReprint = 0;

void setup() {
  Serial.begin(115200);
  delay(3000);

  provisioned = loadProvisioning();
  if (!provisioned) {
    Serial.println("ERROR: board not provisioned. Run 03B first.");
    return;
  }

  WiFi.mode(WIFI_AP);
  WiFi.softAP(SSID, PASS);
  WiFi.setSleep(false);
  WiFi.setTxPower(WIFI_POWER_11dBm);
  Serial.print("TX power setting: ");
  Serial.println(WiFi.getTxPower());

  server.begin();
  Serial.println("Board B (energy test 09B) ready. Waiting for Board A...");
}

void loop() {
  if (!provisioned) return;

  WiFiClient client = server.available();
  if (!client) {
    if (haveSummary && millis() - lastReprint > 10000) {
      Serial.println(summary);
      lastReprint = millis();
    }
    return;
  }
  client.setNoDelay(true);

  // Idle time before Message 1 begins to arrive is NOT timed
  unsigned long w = millis();
  while (client.connected() && !client.available() && millis() - w < 5000) yield();
  if (!client.available()) {
    Serial.println("FAILED: no data from Board A");
    client.stop();
    return;
  }

  uint32_t cpuUs = 0, txUs = 0, wait1Us = 0, wait3Us = 0, a;
  uint8_t m1[22], nB[16], tagB[16], m2[32], m3[16], expected[16];

  uint32_t t0 = micros();                        // window starts

  a = micros();
  bool got1 = readExact(client, m1, 22, 5000);
  wait1Us = micros() - a;
  if (!got1) {
    Serial.println("FAILED: Message 1 incomplete");
    client.stop();
    return;
  }
  const uint8_t *idA = m1;
  const uint8_t *nA = m1 + 6;

  a = micros();
  bool known = (memcmp(idA, PEER_ID, 6) == 0);
  if (known) {
    esp_fill_random(nB, 16);
    makeTag(MY_ID, nA, nB, tagB);
    memcpy(m2, nB, 16);
    memcpy(m2 + 16, tagB, 16);
  }
  cpuUs += micros() - a;
  if (!known) {
    Serial.println("REJECTED: unknown ID in Message 1");
    client.stop();
    return;
  }

  a = micros();
  client.write(m2, 32);                          // Message 2
  txUs += micros() - a;

  a = micros();
  bool got3 = readExact(client, m3, 16, 5000);   // wait for Message 3
  wait3Us = micros() - a;
  if (!got3) {
    Serial.println("FAILED: Message 3 not received");
    client.stop();
    return;
  }

  a = micros();
  makeTag(PEER_ID, nB, nA, expected);
  bool genuine = tagsEqual(expected, m3);
  cpuUs += micros() - a;

  uint32_t totalUs = micros() - t0;              // window ends

  delay(100);
  client.stop();

  if (!genuine) {
    Serial.println("REJECTED: wrong tag from Board A");
    return;
  }

  totals[good] = totalUs;
  good++;
  sumTotal += totalUs;
  sumCpu += cpuUs;
  sumTx += txUs;
  sumWait1 += wait1Us;
  sumWait3 += wait3Us;

  Serial.printf("Run %d: total=%lu us  cpu=%lu us  tx=%lu us  wait1=%lu us  wait3=%lu us\n",
                good, (unsigned long)totalUs, (unsigned long)cpuUs,
                (unsigned long)txUs, (unsigned long)wait1Us, (unsigned long)wait3Us);

  if (good == RUNS) {
    double avgTotal = sumTotal / good;
    double avgCpu = sumCpu / good;
    double avgTx = sumTx / good;
    double avgW1 = sumWait1 / good;
    double avgW3 = sumWait3 / good;
    double avgOther = avgTotal - avgCpu - avgTx - avgW1 - avgW3;
    double med = medianOf(totals, good);

    double tTx = avgTx * 1e-6;
    double eFullMean = V_SUPPLY * (I_TX * tTx + I_RX * (avgTotal * 1e-6 - tTx));
    double eFullMed  = V_SUPPLY * (I_TX * tTx + I_RX * (med * 1e-6 - tTx));
    double eMarg     = V_SUPPLY * (I_TX - I_RX) * tTx;

    snprintf(summary, sizeof(summary),
             "===== BOARD B AVERAGES (09B) =====\n"
             "Successful runs  : %d\n"
             "Total time mean  : %.1f us\n"
             "Total time median: %.1f us\n"
             "Total time min   : %lu us\n"
             "Total time max   : %lu us\n"
             "CPU time         : %.1f us\n"
             "TX time          : %.1f us\n"
             "Wait for Msg 1   : %.1f us\n"
             "Wait for Msg 3   : %.1f us\n"
             "Other            : %.1f us\n"
             "Energy, full window, mean total (mJ)  : %.3f\n"
             "Energy, full window, median total (mJ): %.3f\n"
             "Energy, marginal TX only (mJ)         : %.3f",
             good, avgTotal, med, (unsigned long)minOf(totals, good), (unsigned long)maxOf(totals, good),
             avgCpu, avgTx, avgW1, avgW3, avgOther,
             eFullMean * 1000.0, eFullMed * 1000.0, eMarg * 1000.0);
    Serial.println(summary);
    haveSummary = true;
    lastReprint = millis();

    sumTotal = sumCpu = sumTx = sumWait1 = sumWait3 = 0;
    good = 0;
  }
}
