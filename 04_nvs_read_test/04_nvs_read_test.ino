// Read-only NVS check. Upload to either board AFTER provisioning. Writes nothing.
#include <Preferences.h>
Preferences prefs;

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
  delay(3000);   // time to open the Serial Monitor

  uint8_t key[16], myId[6], peer[6];

  prefs.begin("node", true);               // true = read only
  size_t a = prefs.getBytes("key", key, 16);
  size_t b = prefs.getBytes("myid", myId, 6);
  size_t c = prefs.getBytes("peer", peer, 6);
  prefs.end();

  Serial.println("=== NVS read test ===");

  if (a == 16) printHex("Key     : ", key, 16);
  else         Serial.println("Key     : NOT FOUND");

  if (b == 6)  printHex("My ID   : ", myId, 6);
  else         Serial.println("My ID   : NOT FOUND");

  if (c == 6)  printHex("Peer ID : ", peer, 6);
  else         Serial.println("Peer ID : NOT FOUND");

  if (a == 16 && b == 6 && c == 6) Serial.println("RESULT: all values found in NVS");
  else                             Serial.println("RESULT: board is not provisioned (run 03A or 03B)");
}

void loop() {}
