// Upload to EACH board (one at a time). Prints the factory MAC address.
#include <esp_mac.h>

void setup() {
  Serial.begin(115200);
  delay(1000);

  uint8_t mac[6];
  esp_read_mac(mac, ESP_MAC_WIFI_STA);

  Serial.println("Real ESP32 is working");
  Serial.print("This board's MAC address: ");
  for (int i = 0; i < 6; i++) {
    if (mac[i] < 16) Serial.print("0");
    Serial.print(mac[i], HEX);
    if (i < 5) Serial.print(":");
  }
  Serial.println();
}

void loop() {}
