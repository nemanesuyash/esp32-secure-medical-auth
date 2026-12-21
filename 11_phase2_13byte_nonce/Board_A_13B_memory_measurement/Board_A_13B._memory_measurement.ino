/*
  Modified version: 13-byte nonce
  ESP32 Medical Node - Board A (CLIENT)

  Protocol:
    Msg1 A -> B : IDa | Na        = 15 bytes
    Msg2 B -> A : IDb | Nb | Tb   = 31 bytes
    Msg3 A -> B : Ta              = 16 bytes
    Total communication           = 62 bytes

  AES-CMAC mutual authentication.
  Serial Monitor: 115200 baud.
*/

#include <Arduino.h>
#include <WiFi.h>
#include <Preferences.h>
#include "esp_system.h"
#include "esp_heap_caps.h"
#include "mbedtls/cipher.h"
#include "mbedtls/cmac.h"

// ===================== 1. ROLE =================================
#define ROLE_CLIENT
// #define ROLE_SERVER

// ===================== 2. SHARED SETTINGS ======================
#define FORCE_REPROVISION 1

static const char* AP_SSID = "MedNodeAP";
static const char* AP_PASS = "medicalnode123";
static const uint16_t PORT = 5000;

#define NUM_RUNS 30
#define RELEASE_WAIT_S 130
#define HS_STACK_BYTES 8192

static const uint8_t PSK_DEFAULT[16] = {
  0x7A, 0x3F, 0xC1, 0x58, 0x92, 0xE4, 0x0B, 0xD6,
  0x4D, 0xA9, 0x61, 0xF2, 0x8C, 0x35, 0xBE, 0x17
};

static const uint16_t ID_A = 0xA001;
static const uint16_t ID_B = 0xB002;

// ===================== 3. PROTOCOL SETTINGS ====================
#define ID_LEN     2
#define NONCE_LEN  13
#define TAG_LEN    16

#define MSG1_LEN   (ID_LEN + NONCE_LEN)
#define MSG2_LEN   (ID_LEN + NONCE_LEN + TAG_LEN)
#define MSG3_LEN   (TAG_LEN)

#define MACIN_LEN  (1 + ID_LEN + ID_LEN + NONCE_LEN + NONCE_LEN)

static uint8_t gKey[16];
static uint16_t gOwnId = 0;
static uint16_t gPeerId = 0;

// ===================== 4. STRUCTURES ===========================
struct HsCtx {
  WiFiClient* c;
  bool ok;
  uint32_t t_us;
  uint32_t hsExtra;
};

struct RunResult {
  bool ok;
  uint32_t t_us, idle, conn, lowest, after, stack;
};

struct TaskCtx {
  void (*fn)(void*);
  void* arg;
  volatile bool done;
  volatile uint32_t hwm;
};

// ===================== 5. NVS ==================================
static bool loadOrProvision() {
  Preferences p;

  if (!p.begin("auth", false)) return false;

  if (FORCE_REPROVISION || !p.isKey("key")) {
    p.putBytes("key", PSK_DEFAULT, 16);
    p.putUShort("own", ID_A);
    p.putUShort("peer", ID_B);

    Serial.println("NVS: provisioned key and IDs");
  } else {
    Serial.println("NVS: already provisioned, using stored values");
  }

  bool ok = (p.getBytes("key", gKey, 16) == 16);

  gOwnId = p.getUShort("own", 0);
  gPeerId = p.getUShort("peer", 0);

  p.end();

  return ok && gOwnId != 0 && gPeerId != 0;
}

// ===================== 6. AES-CMAC ==============================
static bool aesCmac(
  const uint8_t* in,
  size_t len,
  uint8_t out[16]
) {
  const mbedtls_cipher_info_t* info =
    mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_128_ECB);

  if (!info) return false;

  return mbedtls_cipher_cmac(
    info,
    gKey,
    128,
    in,
    len,
    out
  ) == 0;
}

// ===================== 7. MAC INPUT =============================
static void buildMacInput(
  uint8_t label,
  uint16_t id1,
  uint16_t id2,
  const uint8_t* n1,
  const uint8_t* n2,
  uint8_t* o
) {
  o[0] = label;

  o[1] = id1 >> 8;
  o[2] = id1 & 0xFF;

  o[3] = id2 >> 8;
  o[4] = id2 & 0xFF;

  memcpy(o + 5, n1, NONCE_LEN);
  memcpy(o + 5 + NONCE_LEN, n2, NONCE_LEN);
}

// ===================== 8. CONSTANT-TIME COMPARISON ==============
static bool ctEqual(
  const uint8_t* a,
  const uint8_t* b,
  size_t n
) {
  uint8_t d = 0;

  for (size_t i = 0; i < n; i++) {
    d |= a[i] ^ b[i];
  }

  return d == 0;
}

// ===================== 9. ID FUNCTIONS ==========================
static void putId(uint8_t* b, uint16_t id) {
  b[0] = id >> 8;
  b[1] = id & 0xFF;
}

static uint16_t getId(const uint8_t* b) {
  return ((uint16_t)b[0] << 8) | b[1];
}

// ===================== 10. RECEIVE EXACT DATA ==================
static bool readExact(
  WiFiClient& c,
  uint8_t* buf,
  size_t n,
  uint32_t timeoutMs = 3000
) {
  size_t got = 0;
  uint32_t t0 = millis();

  while (got < n && (millis() - t0) < timeoutMs) {

    if (c.available()) {
      int r = c.read(buf + got, n - got);

      if (r > 0) got += r;
    } else {
      if (!c.connected()) break;
      yield();
    }
  }

  return got == n;
}

// ===================== 11. MEMORY HELPERS ======================
static inline uint32_t heapNow() {
  return esp_get_free_heap_size();
}

static inline uint32_t minFreeHeap() {
  return heap_caps_get_minimum_free_size(MALLOC_CAP_DEFAULT);
}

static inline void lowestUpdate(uint32_t& lowest) {
  uint32_t h = heapNow();

  if (h < lowest) lowest = h;
}

// ===================== 12. TASK FUNCTIONS ======================
static void taskTramp(void* p) {
  TaskCtx* t = (TaskCtx*)p;

  t->fn(t->arg);

  t->hwm = uxTaskGetStackHighWaterMark(NULL);
  t->done = true;

  vTaskDelete(NULL);
}

static uint32_t runInTask(
  void (*fn)(void*),
  void* arg
) {
  TaskCtx t;

  t.fn = fn;
  t.arg = arg;
  t.done = false;
  t.hwm = 0;

  if (xTaskCreate(
        taskTramp,
        "hs",
        HS_STACK_BYTES,
        &t,
        1,
        NULL
      ) != pdPASS) {
    return 0xFFFFFFFF;
  }

  while (!t.done) delay(1);

  return HS_STACK_BYTES - t.hwm;
}

// ===================== 13. BOOT INFORMATION ====================
static void printBoot(const char* role) {
  Serial.printf("\n=== %s ===\n", role);

  Serial.printf(
    "Flash used by sketch (bytes): %u\n",
    (unsigned)ESP.getSketchSize()
  );

  Serial.printf(
    "Heap total (bytes): %u\n",
    (unsigned)ESP.getHeapSize()
  );

  Serial.printf(
    "Free heap at boot (bytes): %u\n",
    (unsigned)ESP.getFreeHeap()
  );
}

static const char* CSV_HEADER =
  "run,ok,time_us,heap_idle,heap_conn,heap_lowest,heap_after,stack_used_bytes";

// ===================== 14. CLIENT HANDSHAKE ====================
static void clientHandshake(void* arg) {

  HsCtx* x = (HsCtx*)arg;
  WiFiClient& c = *x->c;

  uint8_t Na[NONCE_LEN], Nb[NONCE_LEN];

  uint8_t m1[MSG1_LEN];
  uint8_t m2[MSG2_LEN];
  uint8_t m3[MSG3_LEN];

  uint8_t macIn[MACIN_LEN];
  uint8_t expect[TAG_LEN];

  bool ok = false;

  uint32_t h0 = heapNow();
  uint32_t lowest = h0;

  uint32_t t0 = micros();

  do {

    // Generate 13-byte client nonce
    esp_fill_random(Na, NONCE_LEN);

    // Msg1: IDa | Na
    putId(m1, gOwnId);

    memcpy(m1 + ID_LEN, Na, NONCE_LEN);

    if (c.write(m1, MSG1_LEN) != MSG1_LEN) break;

    lowestUpdate(lowest);

    // Receive Msg2
    if (!readExact(c, m2, MSG2_LEN)) break;

    lowestUpdate(lowest);

    // Verify server ID
    if (getId(m2) != gPeerId) break;

    // Extract server nonce
    memcpy(Nb, m2 + ID_LEN, NONCE_LEN);

    // Verify server authentication tag
    buildMacInput(
      0x02,
      gPeerId,
      gOwnId,
      Nb,
      Na,
      macIn
    );

    if (!aesCmac(macIn, MACIN_LEN, expect)) break;

    if (!ctEqual(
          expect,
          m2 + ID_LEN + NONCE_LEN,
          TAG_LEN
        )) {
      break;
    }

    // Generate client authentication tag
    buildMacInput(
      0x03,
      gOwnId,
      gPeerId,
      Na,
      Nb,
      macIn
    );

    if (!aesCmac(macIn, MACIN_LEN, m3)) break;

    // Msg3: Ta
    if (c.write(m3, MSG3_LEN) != MSG3_LEN) break;

    ok = true;

  } while (0);

  x->t_us = micros() - t0;

  lowestUpdate(lowest);

  x->hsExtra = h0 - lowest;
  x->ok = ok;
}

// ===================== 15. ONE TEST RUN =========================
static RunResult doRun() {

  RunResult r = {};

  WiFiClient c;

  r.idle = heapNow();

  if (!c.connect(IPAddress(192, 168, 4, 1), PORT)) {
    return r;
  }

  c.setNoDelay(true);

  r.conn = heapNow();

  HsCtx x = {&c, false, 0, 0};

  r.stack = runInTask(clientHandshake, &x);

  r.ok = x.ok && (r.stack != 0xFFFFFFFF);

  r.t_us = x.t_us;

  r.lowest = r.conn - x.hsExtra;

  c.stop();

  delay(100);

  r.after = heapNow();

  return r;
}

// ===================== 16. MEDIAN CALCULATION ===================
static uint32_t medianOf(uint32_t* a, int n) {

  for (int i = 1; i < n; i++) {

    uint32_t v = a[i];
    int j = i - 1;

    while (j >= 0 && a[j] > v) {
      a[j + 1] = a[j];
      j--;
    }

    a[j + 1] = v;
  }

  return (n % 2)
    ? a[n / 2]
    : (a[n / 2 - 1] + a[n / 2]) / 2;
}

// ===================== 17. SETUP ================================
void setup() {

  Serial.begin(115200);
  delay(1000);

  printBoot("CLIENT (Board A)");

  if (!loadOrProvision()) {
    Serial.println("NVS FAILED");

    while (true) delay(1000);
  }

  WiFi.mode(WIFI_STA);
  WiFi.setSleep(false);

  WiFi.begin(AP_SSID, AP_PASS);

  while (WiFi.status() != WL_CONNECTED) {
    delay(200);
  }

  WiFi.setTxPower(WIFI_POWER_11dBm);

  Serial.printf(
    "Wi-Fi joined. Free heap now: %u\n",
    (unsigned)heapNow()
  );

  delay(1500);

  Serial.println(CSV_HEADER);

  uint32_t times[NUM_RUNS];

  uint32_t tSum = 0;
  uint32_t tMin = 0xFFFFFFFF;
  uint32_t tMax = 0;

  uint32_t maxSock = 0;
  uint32_t maxHs = 0;
  uint32_t maxStk = 0;

  uint32_t firstIdle = 0;
  uint32_t lastAfter = 0;

  int good = 0;

  // Perform 30 authentication runs
  for (int i = 1; i <= NUM_RUNS; i++) {

    RunResult r = doRun();

    Serial.printf(
      "%d,%d,%u,%u,%u,%u,%u,%u\n",
      i,
      r.ok ? 1 : 0,
      (unsigned)r.t_us,
      (unsigned)r.idle,
      (unsigned)r.conn,
      (unsigned)r.lowest,
      (unsigned)r.after,
      (unsigned)r.stack
    );

    if (i == 1) firstIdle = r.idle;

    lastAfter = r.after;

    if (r.ok) {

      times[good++] = r.t_us;

      tSum += r.t_us;

      if (r.t_us < tMin) tMin = r.t_us;
      if (r.t_us > tMax) tMax = r.t_us;

      uint32_t sock = r.idle - r.conn;
      uint32_t hs = r.conn - r.lowest;

      if (sock > maxSock) maxSock = sock;
      if (hs > maxHs) maxHs = hs;
      if (r.stack > maxStk) maxStk = r.stack;
    }

    delay(1000);
  }

  // ===================== SUMMARY ================================
  Serial.println("\n--- CLIENT SUMMARY ---");

  Serial.printf(
    "Successful handshakes: %d of %d\n",
    good,
    NUM_RUNS
  );

  if (good) {

    uint32_t med = medianOf(times, good);

    Serial.printf(
      "Time (us): median %u, mean %u, min %u, max %u\n",
      (unsigned)med,
      (unsigned)(tSum / good),
      (unsigned)tMin,
      (unsigned)tMax
    );

    Serial.printf(
      "Heap used by TCP socket (max, bytes): %u\n",
      (unsigned)maxSock
    );

    Serial.printf(
      "Extra heap during handshake (max, bytes): %u\n",
      (unsigned)maxHs
    );

    Serial.printf(
      "Peak stack used by handshake (bytes): %u\n",
      (unsigned)maxStk
    );
  }

  uint32_t lost =
    (firstIdle > lastAfter)
      ? firstIdle - lastAfter
      : 0;

  Serial.printf(
    "Free heap lost over the whole test (bytes): %u\n",
    (unsigned)lost
  );

  Serial.printf(
    "Lowest free heap since boot (bytes): %u\n",
    (unsigned)minFreeHeap()
  );

  if (RELEASE_WAIT_S > 0) {

    Serial.printf(
      "Waiting %d s for closed connections to release memory...\n",
      RELEASE_WAIT_S
    );

    delay((uint32_t)RELEASE_WAIT_S * 1000UL);

    Serial.printf(
      "Free heap now: %u (right after last run: %u, before first run: %u)\n",
      (unsigned)heapNow(),
      (unsigned)lastAfter,
      (unsigned)firstIdle
    );
  }

  Serial.println("Press the EN (reset) button to run again.");
}

void loop() {
  delay(1000);
}

// ===================== END OF BOARD A CODE =====================