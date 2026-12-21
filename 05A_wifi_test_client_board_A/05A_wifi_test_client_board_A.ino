// Board A: joins Board B's network and says hello (client). Upload this SECOND.
#include <WiFi.h>

const char* SSID = "MEDNODE";
const char* PASS = "medpass123";
const char* HOST = "192.168.4.1";   // Board B's address
const uint16_t PORT = 5000;

void setup() {
  Serial.begin(115200);
  delay(3000);

  WiFi.mode(WIFI_STA);
  WiFi.begin(SSID, PASS);
  Serial.print("Joining Wi-Fi");
  int tries = 0;
  while (WiFi.status() != WL_CONNECTED && tries < 40) {
    delay(500);
    Serial.print(".");
    tries++;
  }
  Serial.println();

  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("Wi-Fi FAILED: is Board B powered and running 05B?");
    return;
  }
  Serial.print("Joined. My IP: ");
  Serial.println(WiFi.localIP());

  WiFiClient client;
  if (!client.connect(HOST, PORT)) {
    Serial.println("TCP connect FAILED");
    return;
  }
  Serial.println("Connected to Board B");

  client.println("Hello from Board A");

  unsigned long t = millis();
  while (client.connected() && !client.available() && millis() - t < 5000) {
    delay(10);
  }
  if (client.available()) {
    String reply = client.readStringUntil('\n');
    Serial.print("Reply: ");
    Serial.println(reply);
  } else {
    Serial.println("No reply received");
  }
  client.stop();
}

void loop() {}
