// Provisioning program for Board A. Writes key, own ID and peer ID into NVS (flash).
// Run ONCE on Board A, then upload the main program.
#include <Preferences.h>
Preferences prefs;

// REPLACE this whole line with the KEY line printed by 02_key_generator.
// The SAME key must be used on both boards. Do not commit your real key to a public repository.
const uint8_t KEY[16] = {0x9F, 0x5D, 0x50, 0x9B, 0xDA, 0x1F, 0x98, 0x60, 0x52, 0xA5, 0x59, 0x8B, 0xC8, 0x49, 0x92, 0x12};

const uint8_t MY_ID[6]   = {0x00,0x70,0x07,0xE5,0xB5,0x64};  // Board A
const uint8_t PEER_ID[6] = {0x00,0x70,0x07,0xE7,0xCF,0xA4};  // Board B

void printHex(const char *label, const uint8_t *d, int n) {
  Serial.print(label);
  for (int i = 0; i < n; i++) {
    if (d[i] < 16) Serial.print("0");
    Serial.print(d[i], HEX);
  }
  Serial.println();
}

bool keyIsEmpty() {
  for (int i = 0; i < 16; i++) if (KEY[i] != 0) return false;
  return true;
}

void setup() {
  Serial.begin(115200);
  delay(3000);   // time to open the Serial Monitor

  if (keyIsEmpty()) {
    Serial.println("ERROR: paste your generated KEY line first. Nothing saved.");
    return;
  }

  prefs.begin("node", false);
  prefs.putBytes("key", KEY, 16);
  prefs.putBytes("myid", MY_ID, 6);
  prefs.putBytes("peer", PEER_ID, 6);
  prefs.end();

  uint8_t k2[16], m2[6], p2[6];
  prefs.begin("node", true);
  size_t a = prefs.getBytes("key", k2, 16);
  size_t b = prefs.getBytes("myid", m2, 6);
  size_t c = prefs.getBytes("peer", p2, 6);
  prefs.end();

  printHex("Key     : ", k2, 16);
  printHex("My ID   : ", m2, 6);
  printHex("Peer ID : ", p2, 6);

  if (a == 16 && b == 6 && c == 6 &&
      memcmp(k2, KEY, 16) == 0 && memcmp(m2, MY_ID, 6) == 0 &&
      memcmp(p2, PEER_ID, 6) == 0)
    Serial.println("Verified: Board A values stored in NVS");
  else
    Serial.println("ERROR: stored values do not match");
}

void loop() {}
