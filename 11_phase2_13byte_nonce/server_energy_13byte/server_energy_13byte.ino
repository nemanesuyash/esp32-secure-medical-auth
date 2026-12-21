 #include <Arduino.h>
#include <WiFi.h>
#include <esp_system.h>
#include <esp_cpu.h>
#include <mbedtls/cipher.h>
#include <mbedtls/cmac.h>

// =====================================================
// CONFIGURATION
// =====================================================

#define NONCE_LEN       13
#define ID_LEN          2
#define TAG_LEN         16

#define NUM_RUNS        30
#define RELEASE_WAIT_S  130

#define PORT             5000

const char* AP_SSID = "MedNodeAP";
const char* AP_PASS = "medicalnode123";

const uint16_t ID_A = 0xA001;
const uint16_t ID_B = 0xB002;

// Same PSK as Client
const uint8_t PSK[16] = {
  0x7A, 0x3F, 0xC1, 0x58,
  0x92, 0xE4, 0x0B, 0xD6,
  0x4D, 0xA9, 0x61, 0xF2,
  0x8C, 0x35, 0xBE, 0x17
};

// Energy estimation assumptions
const float SUPPLY_VOLTAGE = 3.3;
const float TX_CURRENT_MA  = 240.0;
const float RX_CURRENT_MA  = 100.0;

// =====================================================
// GLOBALS
// =====================================================

WiFiServer server(PORT);

uint8_t nonceA[NONCE_LEN];
uint8_t nonceB[NONCE_LEN];

uint8_t tagA[TAG_LEN];
uint8_t tagB[TAG_LEN];

uint8_t msg2[ID_LEN + NONCE_LEN + TAG_LEN];

uint32_t runNumber = 0;
uint32_t successfulRuns = 0;

float totalEnergy = 0;
float totalTxTime = 0;
float totalRxTime = 0;
float totalCpuTime = 0;

// =====================================================
// HELPER FUNCTIONS
// =====================================================

void writeID(uint8_t* buffer, uint16_t id) {
  buffer[0] = (id >> 8) & 0xFF;
  buffer[1] = id & 0xFF;
}

uint16_t readID(const uint8_t* buffer) {
  return ((uint16_t)buffer[0] << 8) | buffer[1];
}

bool readExact(WiFiClient& client, uint8_t* buffer,
               size_t length, uint32_t timeoutMs = 10000) {

  size_t received = 0;
  uint32_t start = millis();

  while (received < length &&
         millis() - start < timeoutMs) {

    if (client.available()) {
      int count = client.read(
        buffer + received,
        length - received
      );

      if (count > 0) {
        received += count;
      }
    }

    delay(1);
  }

  return received == length;
}

bool writeExact(WiFiClient& client,
                const uint8_t* buffer,
                size_t length,
                uint32_t& txTimeUs) {

  uint32_t start = micros();

  size_t written = client.write(buffer, length);

  txTimeUs += micros() - start;

  return written == length;
}

// =====================================================
// AES-128-CMAC
// =====================================================

bool calculateCMAC(const uint8_t* data,
                   size_t length,
                   uint8_t* output) {

  const mbedtls_cipher_info_t* cipherInfo =
    mbedtls_cipher_info_from_type(
      MBEDTLS_CIPHER_AES_128_ECB
    );

  if (cipherInfo == NULL) {
    return false;
  }

  int result = mbedtls_cipher_cmac(
    cipherInfo,
    PSK,
    128,
    data,
    length,
    output
  );

  return result == 0;
}

bool compareTags(const uint8_t* a,
                 const uint8_t* b) {

  uint8_t difference = 0;

  for (int i = 0; i < TAG_LEN; i++) {
    difference |= a[i] ^ b[i];
  }

  return difference == 0;
}

// =====================================================
// SERVER AUTHENTICATION
// =====================================================

bool processHandshake(WiFiClient& client) {

  uint8_t msg1[ID_LEN + NONCE_LEN];

  // Receive Msg1: IDa | Na
  if (!readExact(client, msg1, sizeof(msg1))) {
    Serial.println("Msg1 reception failed");
    return false;
  }

  uint16_t receivedID = readID(msg1);

  if (receivedID != ID_A) {
    Serial.println("Invalid Client ID");
    return false;
  }

  memcpy(nonceA, msg1 + ID_LEN, NONCE_LEN);

  // Start server-side handshake measurement
  uint32_t handshakeStart = micros();

  uint32_t txTimeUs = 0;
  uint32_t cpuTimeUs = 0;
  uint32_t cpuCycles = 0;

  // Generate server nonce
  esp_fill_random(nonceB, NONCE_LEN);

  // Construct Tb:
  // Tb = CMAC(K, 0x02 | IDb | IDa | Nb | Na)

  uint8_t inputB[1 + ID_LEN + ID_LEN +
                 NONCE_LEN + NONCE_LEN];

  size_t index = 0;

  inputB[index++] = 0x02;

  writeID(inputB + index, ID_B);
  index += ID_LEN;

  writeID(inputB + index, ID_A);
  index += ID_LEN;

  memcpy(inputB + index, nonceB, NONCE_LEN);
  index += NONCE_LEN;

  memcpy(inputB + index, nonceA, NONCE_LEN);
  index += NONCE_LEN;

  uint32_t cpuStart = micros();
  uint32_t cycleStart = ESP.getCycleCount();

  bool cmacOK = calculateCMAC(
    inputB,
    sizeof(inputB),
    tagB
  );

  cpuCycles += ESP.getCycleCount() - cycleStart;
  cpuTimeUs += micros() - cpuStart;

  if (!cmacOK) {
    Serial.println("Server CMAC calculation failed");
    return false;
  }

  // Construct Msg2: IDb | Nb | Tb

  writeID(msg2, ID_B);

  memcpy(msg2 + ID_LEN, nonceB, NONCE_LEN);

  memcpy(
    msg2 + ID_LEN + NONCE_LEN,
    tagB,
    TAG_LEN
  );

  // Send Msg2
  if (!writeExact(client, msg2, sizeof(msg2), txTimeUs)) {
    Serial.println("Msg2 transmission failed");
    return false;
  }

  // Receive Msg3: Ta
  if (!readExact(client, tagA, TAG_LEN)) {
    Serial.println("Msg3 reception failed");
    return false;
  }

  // Calculate expected Ta:
  // Ta = CMAC(K, 0x03 | IDa | IDb | Na | Nb)

  uint8_t inputA[1 + ID_LEN + ID_LEN +
                 NONCE_LEN + NONCE_LEN];

  index = 0;

  inputA[index++] = 0x03;

  writeID(inputA + index, ID_A);
  index += ID_LEN;

  writeID(inputA + index, ID_B);
  index += ID_LEN;

  memcpy(inputA + index, nonceA, NONCE_LEN);
  index += NONCE_LEN;

  memcpy(inputA + index, nonceB, NONCE_LEN);
  index += NONCE_LEN;

  cpuStart = micros();
  cycleStart = ESP.getCycleCount();

  cmacOK = calculateCMAC(
    inputA,
    sizeof(inputA),
    tagB
  );

  cpuCycles += ESP.getCycleCount() - cycleStart;
  cpuTimeUs += micros() - cpuStart;

  if (!cmacOK) {
    Serial.println("Client tag calculation failed");
    return false;
  }

  // Verify client's authentication tag
  if (!compareTags(tagA, tagB)) {
    Serial.println("AUTHENTICATION FAILED");
    return false;
  }

  // End measurement after Msg3 verification
  uint32_t totalTimeUs = micros() - handshakeStart;

  uint32_t rxEquivalentUs =
    (totalTimeUs > txTimeUs)
      ? totalTimeUs - txTimeUs
      : 0;

  // Energy estimation in mJ
  float txEnergy =
    SUPPLY_VOLTAGE *
    (TX_CURRENT_MA / 1000.0) *
    (txTimeUs / 1000000.0) *
    1000.0;

  float rxEnergy =
    SUPPLY_VOLTAGE *
    (RX_CURRENT_MA / 1000.0) *
    (rxEquivalentUs / 1000000.0) *
    1000.0;

  float energy = txEnergy + rxEnergy;

  runNumber++;
  successfulRuns++;

  totalEnergy += energy;
  totalTxTime += txTimeUs;
  totalRxTime += rxEquivalentUs;
  totalCpuTime += cpuTimeUs;

  Serial.printf(
    "%lu,1,%lu,%lu,%lu,%lu,%lu,%.6f\n",
    (unsigned long)runNumber,
    (unsigned long)totalTimeUs,
    (unsigned long)txTimeUs,
    (unsigned long)rxEquivalentUs,
    (unsigned long)cpuTimeUs,
    (unsigned long)cpuCycles,
    energy
  );

  return true;
}

// =====================================================
// SETUP
// =====================================================

void setup() {

  Serial.begin(115200);
  delay(1500);

  Serial.println();
  Serial.println("==========================================");
  Serial.println("SERVER - BOARD B");
  Serial.println("13-BYTE NONCE ENERGY TEST");
  Serial.println("==========================================");

  Serial.printf(
    "Flash used: %u bytes\n",
    ESP.getSketchSize()
  );

  Serial.printf(
    "Heap total: %u bytes\n",
    ESP.getHeapSize()
  );

  Serial.printf(
    "Free heap at boot: %u bytes\n",
    ESP.getFreeHeap()
  );

  Serial.println("PSK: Configured");
  Serial.println("Client ID: 0xA001");
  Serial.println("Server ID: 0xB002");

  WiFi.mode(WIFI_AP);
  WiFi.setSleep(false);
  WiFi.setTxPower(WIFI_POWER_11dBm);

  bool apStarted = WiFi.softAP(AP_SSID, AP_PASS);

  if (!apStarted) {
    Serial.println("ERROR: AP startup failed");
    return;
  }

  server.begin();

  Serial.println();
  Serial.println("Access Point Started");
  Serial.print("SSID: ");
  Serial.println(AP_SSID);

  Serial.print("Server IP: ");
  Serial.println(WiFi.softAPIP());

  Serial.printf("TCP Port: %d\n", PORT);

  Serial.println();
  Serial.println("Energy assumptions:");
  Serial.println("Voltage = 3.3 V");
  Serial.println("TX Current = 240 mA");
  Serial.println("RX Current = 100 mA");

  Serial.println();
  Serial.println(
    "run,ok,total_us,tx_us,rx_equiv_us,"
    "cpu_us,cpu_cycles,energy_mJ"
  );

  Serial.println("Waiting for Client Board A...");
}

// =====================================================
// MAIN LOOP
// =====================================================

void loop() {

  WiFiClient client = server.available();

  if (!client) {
    delay(10);
    return;
  }

  Serial.println();
  Serial.println("Client connected");

  runNumber = 0;
  successfulRuns = 0;

  totalEnergy = 0;
  totalTxTime = 0;
  totalRxTime = 0;
  totalCpuTime = 0;

  while (client.connected() && runNumber < NUM_RUNS) {

    if (client.available()) {

      bool result = processHandshake(client);

      if (!result) {
        Serial.printf(
          "%lu,0,0,0,0,0,0,0.000000\n",
          (unsigned long)(runNumber + 1)
        );

        delay(100);
      }
    }

    delay(1);
  }

  Serial.println();
  Serial.println("========== SERVER SUMMARY ==========");

  Serial.printf(
    "Successful handshakes: %lu / %d\n",
    (unsigned long)successfulRuns,
    NUM_RUNS
  );

  if (successfulRuns > 0) {

    Serial.printf(
      "Average TX time: %.2f us\n",
      totalTxTime / successfulRuns
    );

    Serial.printf(
      "Average RX-equivalent time: %.2f us\n",
      totalRxTime / successfulRuns
    );

    Serial.printf(
      "Average CPU time: %.2f us\n",
      totalCpuTime / successfulRuns
    );

    Serial.printf(
      "Average estimated energy: %.6f mJ/handshake\n",
      totalEnergy / successfulRuns
    );

    Serial.printf(
      "Total estimated energy: %.6f mJ\n",
      totalEnergy
    );
  }

  Serial.println("====================================");

  client.stop();

  Serial.printf(
    "Waiting %d seconds before next test...\n",
    RELEASE_WAIT_S
  );

  delay(RELEASE_WAIT_S * 1000UL);
}