// Checks mbedTLS AES-CMAC with the public RFC 4493 test vector.
// Expected tag: 070A16B46B4D4144F79BDD9DD04A287C
#include "mbedtls/cipher.h"
#include "mbedtls/cmac.h"

void printHex(const uint8_t *d, int n) {
  for (int i = 0; i < n; i++) {
    if (d[i] < 16) Serial.print("0");
    Serial.print(d[i], HEX);
  }
  Serial.println();
}

void setup() {
  Serial.begin(115200);

  uint8_t key[16] = {0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,
                     0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c};
  uint8_t msg[16] = {0x6b,0xc1,0xbe,0xe2,0x2e,0x40,0x9f,0x96,
                     0xe9,0x3d,0x7e,0x11,0x73,0x93,0x17,0x2a};
  uint8_t tag[16];

  const mbedtls_cipher_info_t *info =
      mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_128_ECB);

  int ret = mbedtls_cipher_cmac(info, key, 128, msg, 16, tag);

  Serial.print("Result code (0 = success): ");
  Serial.println(ret);
  Serial.print("Tag: ");
  printHex(tag, 16);
}

void loop() {}
