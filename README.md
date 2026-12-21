# Secure and Energy Efficient Communication Framework for ESP32 Based Medical Nodes

Two ESP32 boards exchange simulated patient readings over Wi-Fi. The baseline uses pre-shared-key,
3-message AES-CMAC mutual authentication (mbedTLS). The goal is to improve authentication (time, energy,
size, memory) and compare against this baseline. Phase 2 starts with a shorter nonce (16 to 13 bytes, 68 to 62 bytes per handshake).

| Board | Role | Wi-Fi |
|-------|------|-------|
| Board A (MAC 00:70:07:E5:B5:64) | Client / initiator | Joins network `MEDNODE` |
| Board B (MAC 00:70:07:E7:CF:A4) | Server / responder | Creates network `MEDNODE`, IP 192.168.4.1, port 5000 |

## How to open the sketches
Arduino IDE 2.x, board package "esp32 by Espressif Systems", board `ESP32 Dev Module`, Serial Monitor 115200.
Open the `.ino` inside its own folder (folder name = file name). Upload one board at a time.

## Upload order (what goes on which board)

| Step | Folder / sketch | Board A (client) | Board B (server) | What it does / expected output |
|------|-----------------|------------------|------------------|--------------------------------|
| 00 | `00_wokwi_simulation/` (00A to 00D) | simulator only | simulator only | Nonce test, CMAC RFC 4493 test (`070A16B4...287C`), constants demo, single-sketch tags |
| 01 | `01_hardware_setup/01_read_mac` | yes | yes | Prints each board's MAC address |
| 02 | `02_key_generation/02_key_generator` | **one board only** | - | Prints a random `KEY[16]` line; copy it, do not press EN again |
| 03A | `03_provisioning/03A_provision_board_A` | yes | - | Paste key, stores key + IDs in NVS, prints `Verified: Board A ...` |
| 03B | `03_provisioning/03B_provision_board_B` | - | yes | Same key, swapped IDs, prints `Verified: Board B ...` |
| 04 | `04_nvs_test/04_nvs_read_test` | yes | yes | Read-only check, `RESULT: all values found in NVS`; keys must match |
| 05B | `05B_wifi_test_server_board_B` | - | yes (first) | Starts access point |
| 05A | `05_wifi_link_test/05A_..._client_board_A` | yes (second) | - | Hello message exchange |
| 06B | `06B_handshake_server_board_B` | - | yes (first) | Waits for handshake |
| 06A | `06A_handshake_client_board_A` | yes (second) | - | `AUTHENTICATED` on both, handshake time in ms |
| 07A | `07A_test_fake_device_board_A` | yes | 06B keeps running | Fake key rejected |
| 07B | `07B_test_replay_board_A` | yes | 06B keeps running | Replay rejected |
| 07C | `07C_test_modified_message_board_A` | yes (TEST_MODE 1, then 2) | 06B keeps running | Tampered message rejected |
| 08B | `08B_energy_server_board_B` | - | yes (first) | 10 runs + averages block |
| 08A | `08A_energy_client_board_A` | yes (second) | - | 10 runs + averages block |
| 09B | `09B_energy_server_board_B` | - | yes (first) | Adds no-delay, median/min/max, marginal energy |
| 09A | `09A_energy_client_board_A` | yes (second) | - | Same, matched pair with 09B |
| 10 | `10_baseline_auth_memory/` | role CLIENT (second) | role SERVER (first) | One sketch, role switch; flash/RAM/heap/stack |
| 11B | `11_phase2_13byte_nonce/Board_B_13B` | - | yes (first) | 13-byte nonce, memory and timing, 30 runs |
| 11A | `11_phase2_13byte_nonce/Board_A_13B` | yes (second) | - | Matched client for 11B |
| 12B | `11_phase2_13byte_nonce/server_energy_13byte` | - | yes (first) | 13-byte nonce, energy test, CSV + summary |
| 12A | `11_phase2_13byte_nonce/client_energy_13byte` | yes (second) | - | Matched client for 12B |

After every test, re-upload 06A to Board A to return it to normal. Do not mix versions: 08A with 08B, 09A with 09B, 11A with 11B, 12A with 12B.

## Keys and secrets
Provisioning sketches contain an all-zero placeholder key that the program refuses to save. Paste your own generated key locally
and do not commit it. Wi-Fi name and password here are for the isolated test network only.

## Docs
`docs/baseline_results.md` holds the protocol sizes, security test results, timing/energy and memory tables.
`docs/phase2_results.md` compares the 16-byte baseline with the 13-byte version; each value is marked measured, estimated or pending.
