/*
  ESP32 Medical Nodes
  AES-CMAC Mutual Authentication
  Modified nonce length: 13 bytes

  Board B = SERVER
  Wi-Fi AP: MedNodeAP
  IP: 192.168.4.1
  TCP Port: 5000

  Protocol:
  Msg1: IDa | Na       = 15 bytes
  Msg2: IDb | Nb | Tb  = 31 bytes
  Msg3: Ta             = 16 bytes
  Total                = 62 bytes
*/

#include <Arduino.h>
#include <WiFi.h>
#include <Preferences.h>
#include "esp_system.h"
#include "esp_heap_caps.h"
#include "mbedtls/cipher.h"
#include "mbedtls/cmac.h"

// ===================== 1. BOARD ROLE =====================
//#define ROLE_CLIENT
#define ROLE_SERVER

// ===================== 2. SETTINGS ========================

#define FORCE_REPROVISION 1

static const char* AP_SSID = "MedNodeAP";
static const char* AP_PASS = "medicalnode123";

static const uint16_t PORT = 5000;

#define NUM_RUNS        30
#define RELEASE_WAIT_S  130
#define HS_STACK_BYTES  8192

static const uint8_t PSK_DEFAULT[16] = {
  0x7A, 0x3F, 0xC1, 0x58, 0x92, 0xE4, 0x0B, 0xD6,
  0x4D, 0xA9, 0x61, 0xF2, 0x8C, 0x35, 0xBE, 0x17
};

static const uint16_t ID_A = 0xA001;
static const uint16_t ID_B = 0xB002;

// ===================== 3. PROTOCOL SETTINGS =================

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

// ===================== 4. STRUCTURES ========================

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

// ===================== 5. NVS PROVISIONING ==================

static bool loadOrProvision() {

  Preferences p;

  if (!p.begin("auth", false))
    return false;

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

    Serial.println("NVS: already provisioned");
  }

  bool ok = (p.getBytes("key", gKey, 16) == 16);

  gOwnId = p.getUShort("own", 0);
  gPeerId = p.getUShort("peer", 0);

  p.end();

  return ok && gOwnId != 0 && gPeerId != 0;
}

// ===================== 6. AES-CMAC ==========================

static bool aesCmac(
  const uint8_t* in,
  size_t len,
  uint8_t out[16]
) {

  const mbedtls_cipher_info_t* info =
    mbedtls_cipher_info_from_type(
      MBEDTLS_CIPHER_AES_128_ECB
    );

  if (!info)
    return false;

  return mbedtls_cipher_cmac(
    info,
    gKey,
    128,
    in,
    len,
    out
  ) == 0;
}

// ===================== 7. MAC INPUT =========================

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

  memcpy(
    o + 5 + NONCE_LEN,
    n2,
    NONCE_LEN
  );
}

// ===================== 8. CONSTANT-TIME COMPARISON ==========

static bool ctEqual(
  const uint8_t* a,
  const uint8_t* b,
  size_t n
) {

  uint8_t d = 0;

  for (size_t i = 0; i < n; i++)
    d |= a[i] ^ b[i];

  return d == 0;
}

// ===================== 9. ID FUNCTIONS ======================

static void putId(uint8_t* b, uint16_t id) {

  b[0] = id >> 8;
  b[1] = id & 0xFF;
}

static uint16_t getId(const uint8_t* b) {

  return ((uint16_t)b[0] << 8) | b[1];
}

// ===================== 10. TCP READ =========================

static bool readExact(
  WiFiClient& c,
  uint8_t* buf,
  size_t n,
  uint32_t timeoutMs = 3000
) {

  size_t got = 0;

  uint32_t t0 = millis();

  while (
    got < n &&
    (millis() - t0) < timeoutMs
  ) {

    if (c.available()) {

      int r = c.read(buf + got, n - got);

      if (r > 0)
        got += r;

    } else {

      if (!c.connected())
        break;

      yield();
    }
  }

  return got == n;
}

// ===================== 11. MEMORY FUNCTIONS =================

static inline uint32_t heapNow() {
  return esp_get_free_heap_size();
}

static inline uint32_t minFreeHeap() {
  return heap_caps_get_minimum_free_size(
    MALLOC_CAP_DEFAULT
  );
}

static inline void lowestUpdate(uint32_t& lowest) {

  uint32_t h = heapNow();

  if (h < lowest)
    lowest = h;
}

// ===================== 12. TASK FUNCTIONS ===================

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

  if (
    xTaskCreate(
      taskTramp,
      "hs",
      HS_STACK_BYTES,
      &t,
      1,
      NULL
    ) != pdPASS
  )
    return 0xFFFFFFFF;

  while (!t.done)
    delay(1);

  return HS_STACK_BYTES - t.hwm;
}

// ===================== 13. BOOT INFORMATION =================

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

// ===================== 14. SERVER HANDSHAKE =================

#ifdef ROLE_SERVER

static WiFiServer server(PORT);

static uint32_t runCount = 0;

static void serverHandshake(void* arg) {

  HsCtx* x = (HsCtx*)arg;

  WiFiClient& c = *x->c;

  uint8_t Na[NONCE_LEN];
  uint8_t Nb[NONCE_LEN];

  uint8_t m1[MSG1_LEN];
  uint8_t m2[MSG2_LEN];
  uint8_t m3[MSG3_LEN];

  uint8_t macIn[MACIN_LEN];
  uint8_t expect[TAG_LEN];

  bool ok = false;

  uint32_t h0 = heapNow();

  uint32_t lowest = h0;

  uint32_t t0 = 0;

  do {

    // Receive Message 1

    if (!readExact(c, m1, MSG1_LEN))
      break;

    t0 = micros();

    lowestUpdate(lowest);

    // Verify client ID

    if (getId(m1) != gPeerId)
      break;

    // Extract client nonce

    memcpy(
      Na,
      m1 + ID_LEN,
      NONCE_LEN
    );

    // Generate server nonce

    esp_fill_random(Nb, NONCE_LEN);

    // Generate server authentication tag

    buildMacInput(
      0x02,
      gOwnId,
      gPeerId,
      Nb,
      Na,
      macIn
    );

    // Prepare Message 2

    putId(m2, gOwnId);

    memcpy(
      m2 + ID_LEN,
      Nb,
      NONCE_LEN
    );

    if (
      !aesCmac(
        macIn,
        MACIN_LEN,
        m2 + ID_LEN + NONCE_LEN
      )
    )
      break;

    // Send Message 2

    if (c.write(m2, MSG2_LEN) != MSG2_LEN)
      break;

    lowestUpdate(lowest);

    // Receive Message 3

    if (!readExact(c, m3, MSG3_LEN))
      break;

    lowestUpdate(lowest);

    // Verify client authentication tag

    buildMacInput(
      0x03,
      gPeerId,
      gOwnId,
      Na,
      Nb,
      macIn
    );

    if (!aesCmac(macIn, MACIN_LEN, expect))
      break;

    if (!ctEqual(expect, m3, TAG_LEN))
      break;

    ok = true;

  } while (0);

  x->t_us = t0 ? (micros() - t0) : 0;

  lowestUpdate(lowest);

  x->hsExtra = h0 - lowest;

  x->ok = ok;
}

// ===================== 15. SERVER SETUP =====================

void setup() {

  Serial.begin(115200);

  delay(1000);

  printBoot("SERVER (Board B)");

  if (!loadOrProvision()) {

    Serial.println("NVS FAILED");

    while (true)
      delay(1000);
  }

  WiFi.mode(WIFI_AP);

  WiFi.softAP(AP_SSID, AP_PASS);

  WiFi.setSleep(false);

  WiFi.setTxPower(WIFI_POWER_11dBm);

  server.begin();

  server.setNoDelay(true);

  Serial.print("AP IP: ");

  Serial.println(WiFi.softAPIP());

  Serial.printf(
    "Free heap now: %u\n",
    (unsigned)heapNow()
  );

  Serial.println(
    "Server time starts when Msg1 arrives and stops after Msg3 is verified."
  );

  Serial.println(CSV_HEADER);
}

// ===================== 16. SERVER LOOP ======================

void loop() {

  uint32_t idle = heapNow();

  WiFiClient c = server.available();

  if (!c) {

    delay(1);

    return;
  }

  c.setNoDelay(true);

  uint32_t conn = heapNow();

  HsCtx x = {&c, false, 0, 0};

  uint32_t stack = runInTask(
    serverHandshake,
    &x
  );

  bool ok = x.ok && (stack != 0xFFFFFFFF);

  uint32_t lowest = conn - x.hsExtra;

  c.stop();

  delay(100);

  uint32_t after = heapNow();

  runCount++;

  Serial.printf(
    "%u,%d,%u,%u,%u,%u,%u,%u\n",
    (unsigned)runCount,
    ok ? 1 : 0,
    (unsigned)x.t_us,
    (unsigned)idle,
    (unsigned)conn,
    (unsigned)lowest,
    (unsigned)after,
    (unsigned)stack
  );

  Serial.printf(
    "   socket cost %u, handshake extra heap %u, lowest heap since boot %u\n",
    (unsigned)(idle - conn),
    (unsigned)x.hsExtra,
    (unsigned)minFreeHeap()
  );
}

#endif

#if defined(ROLE_CLIENT) && defined(ROLE_SERVER)
#error "Choose only ONE role"
#endif

#if !defined(ROLE_CLIENT) && !defined(ROLE_SERVER)
#error "Choose a role"
#endif






















