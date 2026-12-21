/*
  Baseline: pre-shared key, 3-message AES-CMAC mutual authentication
  ESP32 medical nodes - memory measurement version 2

  One sketch for both boards. Choose the role below, then upload.
    Board A = CLIENT  (joins Wi-Fi, starts the handshake)
    Board B = SERVER  (Wi-Fi access point, listens on TCP port 5000)

  Protocol (IDs 2 bytes, nonces 16 bytes, tags 16 bytes):
    Msg1  A -> B : IDa | Na                       = 18 bytes
    Msg2  B -> A : IDb | Nb | Tb                  = 34 bytes
    Msg3  A -> B : Ta                             = 16 bytes   (total 68)
    Tb = AES-CMAC(K, 0x02 | IDb | IDa | Nb | Na)
    Ta = AES-CMAC(K, 0x03 | IDa | IDb | Na | Nb)

  What is new in version 2:
    - The handshake runs inside its own FreeRTOS task, so the stack figure
      is the real peak stack used by the handshake.
    - 30 runs by default, and the summary reports the MEDIAN time.
    - "Lowest free heap since boot" now uses the same memory pool as the
      other heap columns, so the numbers can be compared.
    - After the runs, the client waits and reads the free heap again, to
      show whether closed connections give their memory back.

  NVS: if the "auth" namespace has no key, the sketch writes the key and IDs
  automatically on first boot. Both boards must use the SAME PSK_DEFAULT.
  (Test key only - never ship a key written in source code.)

  Serial monitor: 115200 baud.
*/

#include <Arduino.h>
#include <WiFi.h>
#include <Preferences.h>
#include "esp_system.h"
#include "esp_heap_caps.h"
#include "mbedtls/cipher.h"
#include "mbedtls/cmac.h"

// ===================== 1. CHOOSE THE ROLE (exactly one) =====================
#define ROLE_CLIENT        // Board A
// #define ROLE_SERVER     // Board B

// ===================== 2. SHARED SETTINGS ===================================
#define FORCE_REPROVISION 0          // set to 1 once to overwrite NVS, then back to 0
static const char*    AP_SSID  = "MedNodeAP";
static const char*    AP_PASS  = "medicalnode123";
static const uint16_t PORT     = 5000;
#define NUM_RUNS        30           // client: number of handshakes
#define RELEASE_WAIT_S  130          // client: seconds to wait at the end (0 = skip)
#define HS_STACK_BYTES  8192         // stack given to the handshake task

// CHANGE THIS KEY (any 16 bytes). It must be identical on both boards.
static const uint8_t PSK_DEFAULT[16] = {
  0x7A, 0x3F, 0xC1, 0x58, 0x92, 0xE4, 0x0B, 0xD6,
  0x4D, 0xA9, 0x61, 0xF2, 0x8C, 0x35, 0xBE, 0x17
};
static const uint16_t ID_A = 0xA001;   // client ID
static const uint16_t ID_B = 0xB002;   // server ID

// ===================== 3. COMMON CODE =======================================
#define ID_LEN     2
#define NONCE_LEN  16
#define TAG_LEN    16
#define MSG1_LEN   (ID_LEN + NONCE_LEN)
#define MSG2_LEN   (ID_LEN + NONCE_LEN + TAG_LEN)
#define MSG3_LEN   (TAG_LEN)
#define MACIN_LEN  (1 + ID_LEN + ID_LEN + NONCE_LEN + NONCE_LEN)

static uint8_t  gKey[16];
static uint16_t gOwnId  = 0;
static uint16_t gPeerId = 0;

// Result of one handshake, filled inside the handshake task
struct HsCtx {
  WiFiClient* c;
  bool ok;
  uint32_t t_us;      // handshake time
  uint32_t hsExtra;   // heap drop while the handshake ran (bytes)
};

// Result of one run, used for printing and statistics
struct RunResult {
  bool ok;
  uint32_t t_us, idle, conn, lowest, after, stack;
};

// Helper that runs a function in its own task and reports peak stack used
struct TaskCtx {
  void (*fn)(void*);
  void* arg;
  volatile bool done;
  volatile uint32_t hwm;
};

static bool loadOrProvision() {
  Preferences p;
  if (!p.begin("auth", false)) return false;
  if (FORCE_REPROVISION || !p.isKey("key")) {
    p.putBytes("key", PSK_DEFAULT, 16);
#ifdef ROLE_CLIENT
    p.putUShort("own", ID_A);
    p.putUShort("peer", ID_B);
#else
    p.putUShort("own", ID_B);
    p.putUShort("peer", ID_A);
#endif
    Serial.println("NVS: provisioned key and IDs");
  } else {
    Serial.println("NVS: already provisioned, using stored values");
  }
  bool ok = (p.getBytes("key", gKey, 16) == 16);
  gOwnId  = p.getUShort("own", 0);
  gPeerId = p.getUShort("peer", 0);
  p.end();
  return ok && gOwnId != 0 && gPeerId != 0;
}

static bool aesCmac(const uint8_t* in, size_t len, uint8_t out[16]) {
  const mbedtls_cipher_info_t* info =
      mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_128_ECB);
  if (!info) return false;
  return mbedtls_cipher_cmac(info, gKey, 128, in, len, out) == 0;
}

static void buildMacInput(uint8_t label, uint16_t id1, uint16_t id2,
                          const uint8_t* n1, const uint8_t* n2, uint8_t* o) {
  o[0] = label;
  o[1] = id1 >> 8;  o[2] = id1 & 0xFF;
  o[3] = id2 >> 8;  o[4] = id2 & 0xFF;
  memcpy(o + 5, n1, NONCE_LEN);
  memcpy(o + 5 + NONCE_LEN, n2, NONCE_LEN);
}

static bool ctEqual(const uint8_t* a, const uint8_t* b, size_t n) {
  uint8_t d = 0;
  for (size_t i = 0; i < n; i++) d |= a[i] ^ b[i];
  return d == 0;
}

static void putId(uint8_t* b, uint16_t id) { b[0] = id >> 8; b[1] = id & 0xFF; }
static uint16_t getId(const uint8_t* b)    { return ((uint16_t)b[0] << 8) | b[1]; }

static bool readExact(WiFiClient& c, uint8_t* buf, size_t n, uint32_t timeoutMs = 3000) {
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

// ---- memory helpers (all use the same default heap pool) ----
static inline uint32_t heapNow()     { return esp_get_free_heap_size(); }
static inline uint32_t minFreeHeap() { return heap_caps_get_minimum_free_size(MALLOC_CAP_DEFAULT); }
static inline void lowestUpdate(uint32_t& lowest) {
  uint32_t h = heapNow();
  if (h < lowest) lowest = h;
}

static void taskTramp(void* p) {
  TaskCtx* t = (TaskCtx*)p;
  t->fn(t->arg);
  t->hwm = uxTaskGetStackHighWaterMark(NULL);   // lowest free stack, in bytes
  t->done = true;
  vTaskDelete(NULL);
}

// Returns the peak stack bytes used by fn, or 0xFFFFFFFF if the task failed to start
static uint32_t runInTask(void (*fn)(void*), void* arg) {
  TaskCtx t;
  t.fn = fn; t.arg = arg; t.done = false; t.hwm = 0;
  if (xTaskCreate(taskTramp, "hs", HS_STACK_BYTES, &t, 1, NULL) != pdPASS) return 0xFFFFFFFF;
  while (!t.done) delay(1);
  return HS_STACK_BYTES - t.hwm;
}

static void printBoot(const char* role) {
  Serial.printf("\n=== %s ===\n", role);
  Serial.printf("Flash used by sketch (bytes): %u\n", (unsigned)ESP.getSketchSize());
  Serial.printf("Heap total (bytes): %u\n", (unsigned)ESP.getHeapSize());
  Serial.printf("Free heap at boot (bytes): %u\n", (unsigned)ESP.getFreeHeap());
}

static const char* CSV_HEADER =
  "run,ok,time_us,heap_idle,heap_conn,heap_lowest,heap_after,stack_used_bytes";

// ===================== 4. CLIENT (BOARD A) ==================================
#ifdef ROLE_CLIENT

// Runs inside the handshake task. Wi-Fi join and TCP connect are NOT included.
static void clientHandshake(void* arg) {
  HsCtx* x = (HsCtx*)arg;
  WiFiClient& c = *x->c;

  uint8_t Na[NONCE_LEN], Nb[NONCE_LEN];
  uint8_t m1[MSG1_LEN], m2[MSG2_LEN], m3[MSG3_LEN];
  uint8_t macIn[MACIN_LEN], expect[TAG_LEN];
  bool ok = false;
  uint32_t h0 = heapNow();
  uint32_t lowest = h0;

  uint32_t t0 = micros();
  do {
    esp_fill_random(Na, NONCE_LEN);
    putId(m1, gOwnId);
    memcpy(m1 + ID_LEN, Na, NONCE_LEN);
    if (c.write(m1, MSG1_LEN) != MSG1_LEN) break;
    lowestUpdate(lowest);

    if (!readExact(c, m2, MSG2_LEN)) break;
    lowestUpdate(lowest);
    if (getId(m2) != gPeerId) break;
    memcpy(Nb, m2 + ID_LEN, NONCE_LEN);

    buildMacInput(0x02, gPeerId, gOwnId, Nb, Na, macIn);
    if (!aesCmac(macIn, MACIN_LEN, expect)) break;
    if (!ctEqual(expect, m2 + ID_LEN + NONCE_LEN, TAG_LEN)) break;   // authenticate B

    buildMacInput(0x03, gOwnId, gPeerId, Na, Nb, macIn);
    if (!aesCmac(macIn, MACIN_LEN, m3)) break;
    if (c.write(m3, MSG3_LEN) != MSG3_LEN) break;
    ok = true;
  } while (0);
  x->t_us = micros() - t0;

  lowestUpdate(lowest);
  x->hsExtra = h0 - lowest;
  x->ok = ok;
}

static RunResult doRun() {
  RunResult r = {};
  WiFiClient c;
  r.idle = heapNow();
  if (!c.connect(IPAddress(192, 168, 4, 1), PORT)) return r;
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

static uint32_t medianOf(uint32_t* a, int n) {
  for (int i = 1; i < n; i++) {              // insertion sort
    uint32_t v = a[i]; int j = i - 1;
    while (j >= 0 && a[j] > v) { a[j + 1] = a[j]; j--; }
    a[j + 1] = v;
  }
  return (n % 2) ? a[n / 2] : (a[n / 2 - 1] + a[n / 2]) / 2;
}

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
  while (WiFi.status() != WL_CONNECTED) delay(200);
  WiFi.setTxPower(WIFI_POWER_11dBm);
  Serial.printf("Wi-Fi joined. Free heap now: %u\n", (unsigned)heapNow());
  delay(1500);

  Serial.println(CSV_HEADER);
  uint32_t times[NUM_RUNS];
  uint32_t tSum = 0, tMin = 0xFFFFFFFF, tMax = 0;
  uint32_t maxSock = 0, maxHs = 0, maxStk = 0;
  uint32_t firstIdle = 0, lastAfter = 0;
  int good = 0;

  for (int i = 1; i <= NUM_RUNS; i++) {
    RunResult r = doRun();
    Serial.printf("%d,%d,%u,%u,%u,%u,%u,%u\n", i, r.ok ? 1 : 0, (unsigned)r.t_us,
                  (unsigned)r.idle, (unsigned)r.conn, (unsigned)r.lowest,
                  (unsigned)r.after, (unsigned)r.stack);
    if (i == 1) firstIdle = r.idle;
    lastAfter = r.after;
    if (r.ok) {
      times[good++] = r.t_us;
      tSum += r.t_us;
      if (r.t_us < tMin) tMin = r.t_us;
      if (r.t_us > tMax) tMax = r.t_us;
      uint32_t sock = r.idle - r.conn;        // socket cost
      uint32_t hs   = r.conn - r.lowest;      // extra heap while the handshake runs
      if (sock > maxSock) maxSock = sock;
      if (hs > maxHs) maxHs = hs;
      if (r.stack > maxStk) maxStk = r.stack; // peak stack used by the handshake
    }
    delay(1000);
  }

  Serial.println("\n--- CLIENT SUMMARY ---");
  Serial.printf("Successful handshakes: %d of %d\n", good, NUM_RUNS);
  if (good) {
    uint32_t med = medianOf(times, good);
    Serial.printf("Time (us): median %u, mean %u, min %u, max %u\n",
                  (unsigned)med, (unsigned)(tSum / good), (unsigned)tMin, (unsigned)tMax);
    Serial.printf("Heap used by TCP socket (max, bytes): %u\n", (unsigned)maxSock);
    Serial.printf("Extra heap during handshake (max, bytes): %u\n", (unsigned)maxHs);
    Serial.printf("Peak stack used by handshake (bytes): %u\n", (unsigned)maxStk);
  }
  uint32_t lost = (firstIdle > lastAfter) ? firstIdle - lastAfter : 0;
  Serial.printf("Free heap lost over the whole test (bytes): %u\n", (unsigned)lost);
  Serial.printf("Lowest free heap since boot (bytes): %u\n", (unsigned)minFreeHeap());

  if (RELEASE_WAIT_S > 0) {
    Serial.printf("Waiting %d s for closed connections to release memory...\n", RELEASE_WAIT_S);
    delay((uint32_t)RELEASE_WAIT_S * 1000UL);
    Serial.printf("Free heap now: %u (right after last run: %u, before first run: %u)\n",
                  (unsigned)heapNow(), (unsigned)lastAfter, (unsigned)firstIdle);
  }
  Serial.println("Press the EN (reset) button to run again.");
}

void loop() { delay(1000); }

#endif  // ROLE_CLIENT

// ===================== 5. SERVER (BOARD B) ==================================
#ifdef ROLE_SERVER

static WiFiServer server(PORT);
static uint32_t runCount = 0;

// Runs inside the handshake task. Time runs from Msg1 received to Msg3 verified.
static void serverHandshake(void* arg) {
  HsCtx* x = (HsCtx*)arg;
  WiFiClient& c = *x->c;

  uint8_t Na[NONCE_LEN], Nb[NONCE_LEN];
  uint8_t m1[MSG1_LEN], m2[MSG2_LEN], m3[MSG3_LEN];
  uint8_t macIn[MACIN_LEN], expect[TAG_LEN];
  bool ok = false;
  uint32_t h0 = heapNow();
  uint32_t lowest = h0;
  uint32_t t0 = 0;

  do {
    if (!readExact(c, m1, MSG1_LEN)) break;
    t0 = micros();
    lowestUpdate(lowest);
    if (getId(m1) != gPeerId) break;
    memcpy(Na, m1 + ID_LEN, NONCE_LEN);

    esp_fill_random(Nb, NONCE_LEN);
    buildMacInput(0x02, gOwnId, gPeerId, Nb, Na, macIn);
    putId(m2, gOwnId);
    memcpy(m2 + ID_LEN, Nb, NONCE_LEN);
    if (!aesCmac(macIn, MACIN_LEN, m2 + ID_LEN + NONCE_LEN)) break;
    if (c.write(m2, MSG2_LEN) != MSG2_LEN) break;
    lowestUpdate(lowest);

    if (!readExact(c, m3, MSG3_LEN)) break;
    lowestUpdate(lowest);
    buildMacInput(0x03, gPeerId, gOwnId, Na, Nb, macIn);
    if (!aesCmac(macIn, MACIN_LEN, expect)) break;
    if (!ctEqual(expect, m3, TAG_LEN)) break;                         // authenticate A
    ok = true;
  } while (0);

  x->t_us = t0 ? (micros() - t0) : 0;
  lowestUpdate(lowest);
  x->hsExtra = h0 - lowest;
  x->ok = ok;
}

void setup() {
  Serial.begin(115200);
  delay(1000);
  printBoot("SERVER (Board B)");
  if (!loadOrProvision()) {
    Serial.println("NVS FAILED");
    while (true) delay(1000);
  }

  WiFi.mode(WIFI_AP);
  WiFi.softAP(AP_SSID, AP_PASS);
  WiFi.setSleep(false);
  WiFi.setTxPower(WIFI_POWER_11dBm);
  server.begin();
  server.setNoDelay(true);
  Serial.print("AP IP: ");
  Serial.println(WiFi.softAPIP());
  Serial.printf("Free heap now: %u\n", (unsigned)heapNow());
  Serial.println("Server time starts when Msg1 arrives and stops after Msg3 is verified.");
  Serial.println(CSV_HEADER);
}

void loop() {
  uint32_t idle = heapNow();
  WiFiClient c = server.available();
  if (!c) { delay(1); return; }

  c.setNoDelay(true);
  uint32_t conn = heapNow();

  HsCtx x = {&c, false, 0, 0};
  uint32_t stack = runInTask(serverHandshake, &x);
  bool ok = x.ok && (stack != 0xFFFFFFFF);
  uint32_t lowest = conn - x.hsExtra;

  c.stop();
  delay(100);
  uint32_t after = heapNow();

  runCount++;
  Serial.printf("%u,%d,%u,%u,%u,%u,%u,%u\n", (unsigned)runCount, ok ? 1 : 0,
                (unsigned)x.t_us, (unsigned)idle, (unsigned)conn, (unsigned)lowest,
                (unsigned)after, (unsigned)stack);
  Serial.printf("   socket cost %u, handshake extra heap %u, lowest heap since boot %u\n",
                (unsigned)(idle - conn), (unsigned)x.hsExtra, (unsigned)minFreeHeap());
}

#endif  // ROLE_SERVER

#if defined(ROLE_CLIENT) && defined(ROLE_SERVER)
#error "Choose only ONE role"
#endif
#if !defined(ROLE_CLIENT) && !defined(ROLE_SERVER)
#error "Choose a role: ROLE_CLIENT or ROLE_SERVER"
#endif
