// Key and IDs stored as constants in the program (simplest method).
const uint8_t K[16] = {0x1A, 0x2B, 0x3C, 0x4D, 0x5E, 0x6F, 0x70, 0x81,
                       0x92, 0xA3, 0xB4, 0xC5, 0xD6, 0xE7, 0xF8, 0x09};  // demo value only
const uint8_t ID_A[6] = {0x24, 0x6F, 0x28, 0x00, 0x00, 0x10};
const uint8_t ID_B[6] = {0x24, 0x6F, 0x28, 0x00, 0x00, 0x11};

void printHex(const char *label, const uint8_t *d, int n) {
  Serial.print(label);
  for (int i = 0; i < n; i++) {
    if (d[i] < 16) Serial.print("0");
    Serial.print(d[i], HEX);
  }
  Serial.println();
}

void setup() {
  Serial.begin(115200);
  Serial.println("Constants loaded from program code");
  printHex("K    : ", K, 16);
  printHex("ID_A : ", ID_A, 6);
  printHex("ID_B : ", ID_B, 6);
}

void loop() {}
