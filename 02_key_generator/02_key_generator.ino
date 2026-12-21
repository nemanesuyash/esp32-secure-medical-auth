// Upload to ONE board only. Copy the printed KEY line into 03A and 03B.
// Do not press EN again after copying (every restart prints a new key).
#include <WiFi.h>

void setup() {
  Serial.begin(115200);
  delay(1000);

  // Start the radio first, so the random numbers are true random
  WiFi.mode(WIFI_STA);
  WiFi.begin("dummy", "dummy");
  delay(2000);

  uint8_t key[16];
  esp_fill_random(key, 16);

  Serial.println("Copy this line:");
  Serial.print("const uint8_t KEY[16] = {");
  for (int i = 0; i < 16; i++) {
    Serial.printf("0x%02X", key[i]);
    if (i < 15) Serial.print(", ");
  }
  Serial.println("};");
}

void loop() {}
