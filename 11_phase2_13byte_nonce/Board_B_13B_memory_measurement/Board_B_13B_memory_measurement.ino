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




























ets Jul 29 2019 12:21:46

rst:0x1 (POWERON_RESET),boot:0x13 (SPI_FAST_FLASH_BOOT)
configsip: 0, SPIWP:0xee
clk_drv:0x00,q_drv:0x00,d_drv:0x00,cs0_drv:0x00,hd_drv:0x00,wp_drv:0x00
mode:DIO, clock div:1
load:0x3fff0030,len:4876
ho 0 tail 12 room 4
load:0x40078000,len:16532
load:0x40080400,len:3500
entry 0x400805b4

=== SERVER (Board B) ===
Flash used by sketch (bytes): 899440
Heap total (bytes): 331948
Free heap at boot (bytes): 284928
NVS: provisioned key and IDs
AP IP: 192.168.4.1
Free heap now: 182612
Server time starts when Msg1 arrives and stops after Msg3 is verified.
run,ok,time_us,heap_idle,heap_conn,heap_lowest,heap_after,stack_used_bytes
1,0,3000579,178664,179008,175780,179940,1788
   socket cost 4294966952, handshake extra heap 3228, lowest heap since boot 164208
2,0,3000533,179452,179052,175772,179940,1784
   socket cost 400, handshake extra heap 3280, lowest heap since boot 164208
3,0,3000793,179124,179020,175788,179940,1784
   socket cost 104, handshake extra heap 3232, lowest heap since boot 164208
4,0,2996571,178656,179016,175788,179940,1796
   socket cost 4294966936, handshake extra heap 3228, lowest heap since boot 164208
5,0,3000470,179452,179052,175848,179940,1784
   socket cost 400, handshake extra heap 3204, lowest heap since boot 164208
6,0,2998852,179156,179016,175788,179940,1796
   socket cost 140, handshake extra heap 3228, lowest heap since boot 164208
7,0,3000715,178984,179304,175772,179940,1852
   socket cost 4294966976, handshake extra heap 3532, lowest heap since boot 164208
8,0,3000381,179452,179304,176024,179680,1788
   socket cost 148, handshake extra heap 3280, lowest heap since boot 164208
9,0,3000503,184140,183320,181484,183880,2056
10,0,3000105,183880,183064,181020,183620,1804
11,0,3000949,183620,182800,180964,183360,1808
12,0,3000904,183360,182540,180500,183100,1812
13,0,3000550,183100,182284,180444,182840,1800
14,0,3000438,182840,182020,180184,182580,1804
15,0,3000467,182580,181764,179720,182320,1808
Wi-Fi joined. Free heap now: 186656
run,ok,time_us,heap_idle,heap_conn,heap_lowest,heap_after,stack_used_bytes
1,1,9598,186420,185412,182096,185972,1788
2,1,9176,185972,185136,181832,185712,1788
3,1,13737,185712,184884,181580,185452,1788
4,1,6389,185452,184624,181320,185192,1796
5,1,6048,185192,184364,181060,184932,1792
6,1,6041,184932,184112,180804,184672,1796
7,1,19050,184672,183852,180572,184412,1784
8,1,14764,184412,183592,180284,184152,1852
9,1,6555,184152,183332,180024,183892,1792
10,1,10329,183892,183072,179768,183632,1796
11,1,6772,183632,182812,179504,183372,1784
12,1,14581,183372,182552,179244,183112,1852
13,1,6507,183112,182292,178984,182852,1792
14,1,6241,182852,182032,178724,182592,1796
15,1,6056,182592,181772,178464,182332,1784
16,1,6170,182332,181512,178204,182072,1788
17,1,6438,182072,181512,178204,182072,1788
18,1,6079,182072,181512,178204,182072,1788
19,1,6135,182072,181512,178204,182072,1788
20,1,6028,182072,181512,178204,182072,1788
21,1,7803,182072,181512,178204,182072,1788
22,1,14327,182072,181512,178204,182072,1852
23,1,9097,182072,181512,178208,182072,1788
24,1,7436,182072,181512,178208,182072,1788
25,1,6061,182072,181512,178204,182072,1788
26,1,6319,182072,181512,178204,182072,1788
27,1,6100,182072,181512,178204,182072,2044
28,1,6638,182072,181512,178204,182072,1788
29,1,6146,182072,181512,178204,182072,1788
30,1,7633,182072,181512,178204,182072,1788

--- CLIENT SUMMARY ---
Successful handshakes: 30 of 30
Time (us): median 6531, mean 8341, min 6028, max 19050
Heap used by TCP socket (max, bytes): 1008
Extra heap during handshake (max, bytes): 3316
Peak stack used by handshake (bytes): 2044
Free heap lost over the whole test (bytes): 4348
Lowest free heap since boot (bytes): 168772
Waiting 130 s for closed connections to release memory...
                                                                er last run: 182072, before first run: 186420)
Press the EN (reset) button to run again.
                                                                0x1 (POWERON_RESET),boot:0x13 (SPI_FAST_FLASH_BOOT)
configsip: 0, SPIWP:0xee
clk_drv:0x00,q_drv:0x00,d_drv:0x00,cs0_drv:0x00,hd_drv:0x00,wp_drv:0x00
mode:DIO, clock div:1
load:0x3fff0030,len:4876
ho 0 tail 12 room 4
load:0x40078000,len:16532
load:0x40080400,len:3500
entry 0x400805b4

=== SERVER (Board B) ===
Flash used by sketch (bytes): 899440
Heap total (bytes): 331948
Free heap at boot (bytes): 284928
NVS: provisioned key and IDs
AP IP: 192.168.4.1
Free heap now: 182616
Server time starts when Msg1 arrives and stops after Msg3 is verified.
run,ok,time_us,heap_idle,heap_conn,heap_lowest,heap_after,stack_used_bytes
1,1,7036,179028,179020,175792,179932,1792
   socket cost 8, handshake extra heap 3228, lowest heap since boot 166288
2,1,8125,179356,179064,175828,179932,1788
   socket cost 292, handshake extra heap 3236, lowest heap since boot 166288
3,1,6465,179444,179316,176036,179932,1788
   socket cost 128, handshake extra heap 3280, lowest heap since boot 166288
4,1,8997,179356,179316,175784,179932,1792
   socket cost 40, handshake extra heap 3532, lowest heap since boot 166288
5,1,6642,179112,179316,176036,179932,1792
   socket cost 4294967092, handshake extra heap 3280, lowest heap since boot 166288
6,1,6105,179104,179024,175792,179932,1788
   socket cost 80, handshake extra heap 3232, lowest heap since boot 166288
7,1,7764,178964,179316,176036,179932,1792
   socket cost 4294966944, handshake extra heap 3280, lowest heap since boot 166288
8,1,7496,179148,179012,175784,179932,1784
   socket cost 136, handshake extra heap 3228, lowest heap since boot 166288
9,1,6261,179444,179316,176036,179932,1788
   socket cost 128, handshake extra heap 3280, lowest heap since boot 166288
10,1,6458,179444,179020,175816,179932,1788
   socket cost 424, handshake extra heap 3204, lowest heap since boot 166288
11,1,7873,179148,179012,175784,179932,1784
   socket cost 136, handshake extra heap 3228, lowest heap since boot 166288
12,1,6664,179444,179012,175772,179932,1788
   socket cost 432, handshake extra heap 3240, lowest heap since boot 166288
13,1,8352,179444,179316,175784,179932,1792
   socket cost 128, handshake extra heap 3532, lowest heap since boot 166288
14,1,8511,179080,179064,175784,179932,1788
   socket cost 16, handshake extra heap 3280, lowest heap since boot 166288
15,1,6537,179444,179064,175860,179932,1788
   socket cost 380, handshake extra heap 3204, lowest heap since boot 166288
16,1,6948,179444,179316,176036,179932,1788
   socket cost 128, handshake extra heap 3280, lowest heap since boot 166288
17,1,6337,179444,179316,176036,179932,1788
   socket cost 128, handshake extra heap 3280, lowest heap since boot 166288
18,1,6296,179444,179064,175784,179932,1788
   socket cost 380, handshake extra heap 3280, lowest heap since boot 166288
19,1,6488,179112,179316,175784,179932,1792
   socket cost 4294967092, handshake extra heap 3532, lowest heap since boot 166288
20,1,6393,179444,179316,175784,179932,1792
   socket cost 128, handshake extra heap 3532, lowest heap since boot 166288
21,1,6465,179444,179316,176036,179932,1788
   socket cost 128, handshake extra heap 3280, lowest heap since boot 166288
22,1,8812,179444,179316,176036,179932,1792
   socket cost 128, handshake extra heap 3280, lowest heap since boot 166288
23,1,6334,179356,179316,176036,179932,1792
   socket cost 40, handshake extra heap 3280, lowest heap since boot 166288
24,1,6897,179148,179012,175784,179932,1784
   socket cost 136, handshake extra heap 3228, lowest heap since boot 166288
25,1,6791,179444,179064,175828,179932,1788
   socket cost 380, handshake extra heap 3236, lowest heap since boot 166288
26,1,6449,179444,179064,175860,179932,1788
   socket cost 380, handshake extra heap 3204, lowest heap since boot 166288
27,1,8351,179444,179316,176036,179932,1788
   socket cost 128, handshake extra heap 3280, lowest heap since boot 166288
28,1,6129,178964,179064,175828,179932,1788
   socket cost 4294967196, handshake extra heap 3236, lowest heap since boot 166288
29,1,5781,179356,179316,175784,179672,1792
   socket cost 40, handshake extra heap 3532, lowest heap since boot 166288
30,1,6678,179184,179048,175520,179672,1796
   socket cost 136, handshake extra heap 3528, lowest heap since boot 166028
































1,1,6858,178956,178984,175752,179904,1792
   socket cost 4294967268, handshake extra heap 3232, lowest heap since boot 166256
2,1,6063,179120,178984,175756,179644,1784
   socket cost 136, handshake extra heap 3228, lowest heap since boot 166256
3,1,6804,179156,178764,175560,179644,1796
   socket cost 392, handshake extra heap 3204, lowest heap since boot 166256
4,1,5881,179156,178720,175516,179384,1796
   socket cost 436, handshake extra heap 3204, lowest heap since boot 166256
5,1,7766,178896,178508,175232,179124,1784
   socket cost 388, handshake extra heap 3276, lowest heap since boot 166052
6,1,11616,178316,178500,175224,179124,1788
   socket cost 4294967112, handshake extra heap 3276, lowest heap since boot 165480
7,1,6418,178636,178200,174960,179124,1788
   socket cost 436, handshake extra heap 3240, lowest heap since boot 165480
8,1,6964,178636,178248,175016,179124,1788
   socket cost 388, handshake extra heap 3232, lowest heap since boot 165480
9,1,6487,178636,178248,175016,179124,1788
   socket cost 388, handshake extra heap 3232, lowest heap since boot 165480
10,1,8478,178604,178500,174972,179124,1788
   socket cost 104, handshake extra heap 3528, lowest heap since boot 165480
11,1,5966,178636,178500,174972,179124,1788
   socket cost 136, handshake extra heap 3528, lowest heap since boot 165480
12,1,6774,178384,178200,174960,178864,1788
   socket cost 184, handshake extra heap 3240, lowest heap since boot 165480
13,1,6946,178124,177932,174704,178864,1792
   socket cost 192, handshake extra heap 3228, lowest heap since boot 165208
14,1,12376,178376,178240,174964,178864,1792
   socket cost 136, handshake extra heap 3276, lowest heap since boot 165208
15,1,6397,178376,177988,174792,178864,1792
   socket cost 388, handshake extra heap 3196, lowest heap since boot 165208
16,1,11639,178376,178240,174712,178864,1856
   socket cost 136, handshake extra heap 3528, lowest heap since boot 165208
17,1,6422,178376,178240,174964,178864,1792
   socket cost 136, handshake extra heap 3276, lowest heap since boot 165208
18,1,6756,178048,177940,174700,178864,1792
   socket cost 108, handshake extra heap 3240, lowest heap since boot 165208
19,1,6599,178376,178240,174964,178864,1792
   socket cost 136, handshake extra heap 3276, lowest heap since boot 165208
20,1,6520,178376,178240,174712,178864,1792
   socket cost 136, handshake extra heap 3528, lowest heap since boot 165208
21,1,7694,178376,178240,174964,178864,1792
   socket cost 136, handshake extra heap 3276, lowest heap since boot 165208
22,1,12499,178056,178240,174712,178864,1792
   socket cost 4294967112, handshake extra heap 3528, lowest heap since boot 165208
23,1,6366,178376,178240,174712,178864,1792
   socket cost 136, handshake extra heap 3528, lowest heap since boot 165208
24,1,6446,178376,178240,174964,178864,1792
   socket cost 136, handshake extra heap 3276, lowest heap since boot 165208
25,1,6299,178376,178240,174964,178864,1792
   socket cost 136, handshake extra heap 3276, lowest heap since boot 165208
26,1,6118,178080,177944,174716,178864,1784
   socket cost 136, handshake extra heap 3228, lowest heap since boot 165208
27,1,5884,178080,177944,174716,178604,1784
   socket cost 136, handshake extra heap 3228, lowest heap since boot 165208
28,1,7502,178116,177724,174516,178604,1796
   socket cost 392, handshake extra heap 3208, lowest heap since boot 165208
29,1,6429,178116,177980,174704,178604,1796
   socket cost 136, handshake extra heap 3276, lowest heap since boot 165208
30,1,6583,177648,177728,174452,178604,1796
   socket cost 4294967216, handshake extra heap 3276, lowest heap since boot 164960
Free heap now: 186280 (right after last run: 182056, before first run: 186644)
Press the EN (reset) button to run again.
                                                                0x1 (POWERON_RESET),boot:0x13 (SPI_FAST_FLASH_BOOT)
configsip: 0, SPIWP:0xee
clk_drv:0x00,q_drv:0x00,d_drv:0x00,cs0_drv:0x00,hd_drv:0x00,wp_drv:0x00
mode:DIO, clock div:1
load:0x3fff0030,len:4876
ho 0 tail 12 room 4
load:0x40078000,len:16532
load:0x40080400,len:3500
entry 0x400805b4

=== CLIENT (Board A) ===
Flash used by sketch (bytes): 896240
Heap total (bytes): 331996
Free heap at boot (bytes): 284976
NVS: provisioned key and IDs
Wi-Fi joined. Free heap now: 186644
run,ok,time_us,heap_idle,heap_conn,heap_lowest,heap_after,stack_used_bytes
1,1,7674,186644,185388,182080,185956,1796
2,1,6308,185956,185140,181820,185696,1796
3,1,8064,185696,184876,181572,185436,1796
4,1,26728,185436,184616,181304,185176,1796
5,1,22687,185176,184356,181044,184916,1788
6,1,7813,184916,184096,180784,184656,1792
7,1,6285,184656,183836,180524,184396,1796
8,1,6590,184396,183576,180264,184136,1784
9,1,6750,184136,183316,180004,183876,1788
10,1,17469,183876,183056,179744,183616,1792
11,1,12752,183616,182796,179484,183356,1796
12,1,6464,183356,182536,179224,183096,1784
13,1,6536,183096,182276,178964,182836,1788
14,1,6553,182836,182016,178704,182576,1792
15,1,19133,182576,181756,178444,182316,1796
16,1,13043,182316,181496,178184,182056,1784
17,1,8034,182056,181496,178184,182056,1784
18,1,8277,182056,181496,178184,182056,1784
19,1,19289,182056,181496,178184,182056,1784
20,1,7261,182056,181496,178184,182056,1784
21,1,6713,182056,181496,178184,182056,1784
22,1,8250,182056,181496,178184,182056,1784
23,1,6208,182056,181496,178184,182056,1784
24,1,6291,182056,181496,178184,182056,1784
25,1,7502,182056,181496,178184,182056,1784
26,1,8088,182056,181496,178184,182056,1848
27,1,11579,182056,181496,178184,182056,1784
28,1,9361,182056,181496,178184,182056,2040
29,1,8853,182056,181496,178184,182056,1784
30,1,7962,182056,181496,178184,182056,1784

--- CLIENT SUMMARY ---
Successful handshakes: 30 of 30
Time (us): median 7998, mean 10150, min 6208, max 26728
Heap used by TCP socket (max, bytes): 1256
Extra heap during handshake (max, bytes): 3320
Peak stack used by handshake (bytes): 2040
Free heap lost over the whole test (bytes): 4588
Lowest free heap since boot (bytes): 168936
Waiting 130 s for closed connections to release memory...
