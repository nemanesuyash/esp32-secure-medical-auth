// Board B: creates the Wi-Fi network and waits (server). Upload this FIRST.
#include <WiFi.h>

const char* SSID = "MEDNODE";
const char* PASS = "medpass123";
WiFiServer server(5000);

void setup() {
  Serial.begin(115200);
  delay(3000);

  WiFi.mode(WIFI_AP);
  WiFi.softAP(SSID, PASS);
  Serial.print("Access point started. IP: ");
  Serial.println(WiFi.softAPIP());

  server.begin();
  Serial.println("Waiting for Board A...");
}

void loop() {
  WiFiClient client = server.available();
  if (client) {
    Serial.println("Board A connected");
    unsigned long t = millis();
    while (client.connected() && millis() - t < 5000) {
      if (client.available()) {
        String msg = client.readStringUntil('\n');
        Serial.print("Received: ");
        Serial.println(msg);
        client.println("Hello from Board B");
        break;
      }
    }
    client.stop();
    Serial.println("Done. Waiting again...");
  }
}
