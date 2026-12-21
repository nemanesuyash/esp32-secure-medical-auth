// One sketch plays both Node A and Node B: generates two nonces and both CMAC tags.
#include <WiFi.h>
#include "mbedtls/cipher.h"
#include "mbedtls/cmac.h"

const uint8_t K[16] = {0x1A,0x2B,0x3C,0x4D,0x5E,0x6F,0x70,0x81,
                       0x92,0xA3,0xB4,0xC5,0xD6,0xE7,0xF8,0x09};  // demo value only
const uint8_t ID_A[6] = {0x24,0x6F,0x28,0x00,0x00,0x10};
const uint8_t ID_B[6] = {0x24,0x6F,0x28,0x00,0x00,0x11};

void printHex(const char *label, const uint8_t *d, int n) {
  Serial.print(label);
  for (int i = 0; i < n; i++) {
    if (d[i] < 16) Serial.print("0");
    Serial.print(d[i], HEX);
  }
  Serial.println();
}

// tag = CMAC(K, id + nonce1 + nonce2)
bool makeTag(const uint8_t *id, const uint8_t *n1, const uint8_t *n2, uint8_t *tag) {
  uint8_t msg[6 + 16 + 16];
  memcpy(msg,      id, 6);
  memcpy(msg + 6,  n1, 16);
  memcpy(msg + 22, n2, 16);

  const mbedtls_cipher_info_t *info =
      mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_128_ECB);
  return mbedtls_cipher_cmac(info, K, 128, msg, sizeof(msg), tag) == 0;
}

void setup() {
  Serial.begin(115200);

  WiFi.mode(WIFI_STA);
  WiFi.begin("Wokwi-GUEST", "", 6);
  delay(1000);

  uint8_t N_A[16], N_B[16];
  esp_fill_random(N_A, 16);
  esp_fill_random(N_B, 16);

  uint8_t TAG_B[16], TAG_A[16];
  bool ok1 = makeTag(ID_B, N_A, N_B, TAG_B);
  bool ok2 = makeTag(ID_A, N_B, N_A, TAG_A);

  printHex("N_A   : ", N_A, 16);
  printHex("N_B   : ", N_B, 16);
  printHex("TAG_B : ", TAG_B, 16);
  printHex("TAG_A : ", TAG_A, 16);
  Serial.println((ok1 && ok2) ? "CMAC OK" : "CMAC ERROR");
}

void loop() {}
