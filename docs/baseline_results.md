# Baseline results (all values are for Board A unless stated)

## Protocol (sketches 06-09, 6-byte MAC IDs)

| Message | Direction | Contents | Size |
|---------|-----------|----------|------|
| 1 | A to B | ID_A + N_A | 6 + 16 = 22 bytes |
| 2 | B to A | N_B + TAG_B | 16 + 16 = 32 bytes |
| 3 | A to B | TAG_A | 16 bytes |
| Total | | | 70 bytes |

TAG_B = AES-CMAC(K, ID_B + N_A + N_B); TAG_A = AES-CMAC(K, ID_A + N_B + N_A).
The memory sketch (folder 10) uses a variant with 2-byte IDs and a label byte: 68 bytes in total.

### Variant used for Phase 2 comparison (folder 10 and sketches 11/12)

| Message | Direction | Contents | Size (16-byte nonce) |
|---------|-----------|----------|----------------------|
| 1 | A to B | ID_A + N_A | 2 + 16 = 18 bytes |
| 2 | B to A | ID_B + N_B + TAG_B | 2 + 16 + 16 = 34 bytes |
| 3 | A to B | TAG_A | 16 bytes |
| Total | | | 68 bytes |

TAG_B = AES-CMAC(K, 0x02 | ID_B | ID_A | N_B | N_A); TAG_A = AES-CMAC(K, 0x03 | ID_A | ID_B | N_A | N_B).
The label bytes 0x02 and 0x03 are not sent; they are only part of the MAC input.

**Which baseline to compare against:** Phase 2 variants (13-byte nonce and later) are compared with the
68-byte, 16-byte-nonce reference measured by the Phase 2 test sketch (11A/11B), not with the 70-byte version above.
The 70-byte version and the timing tables below use a different sketch structure, so their times are not directly
comparable with Phase 2 times. Phase 2 results are recorded in `phase2_results.md`.

## Security tests (07) - all passed

| Test | Result |
|------|--------|
| 07A fake device (wrong key) | A rejected B's tag; B timed out waiting for Message 3 |
| 07B replay attack | N_B differed between sessions; B rejected the replayed TAG_A |
| 07C modified message (mode 1 and 2) | A rejected modified Message 2; B rejected modified Message 3 |

## Timing and estimated energy (08 and 09)

| Run set | Board | Median total | Mean total | Min | Max | Full-window energy | Marginal TX energy |
|---------|-------|--------------|------------|-----|-----|--------------------|--------------------|
| 06 (millis, 10 runs) | A | - | 20.4 ms | 17 ms (first reading) | - | - | - |
| 09 (v2 fixed, 10 runs) | A | 66.998 ms | 75.210 ms | 22.387 ms | 158.165 ms | 22.800 mJ (median) / 25.510 mJ (mean) | 0.690 mJ |
| 09 (v2 fixed, 10 runs) | B | 29.575 ms | 32.753 ms | 13.195 ms | 62.983 ms | 10.206 mJ (median) / 11.255 mJ (mean) | 0.447 mJ |

Assumptions: 3.3 V, I_TX = 0.240 A, I_RX = 0.100 A, Wi-Fi sleep off, TX power 11 dBm.
Energy values are estimates from datasheet currents, not measurements. Waiting dominates (about 97 to 98 percent of Board A's time).

## Memory (folder 10, same sketch on both roles)

| Static memory | Client (Board A) | Server (Board B) |
|---------------|------------------|------------------|
| Flash | 896,116 bytes (68%) | 899,292 bytes (68%) |
| Static RAM | 46,952 bytes (14%) | 47,000 bytes (14%) |

| Runtime (30 runs, Board A) | Value |
|----------------------------|-------|
| Handshake time | median 11,035 us, mean 13,440 us, min 6,122 us, max 32,804 us |
| Peak stack used by handshake | 2,068 bytes |
| Extra heap during handshake (max) | 3,320 bytes |
| TCP socket heap (max) | 1,256 bytes |
| Free heap lost over the test | 4,588 bytes (stopped growing after run 16) |
| Lowest free heap since boot | 168,752 bytes (includes the 8 KB measurement task) |

Open item: the free-heap reading after the 130-second wait was not captured. Status: still open; fill in when measured.

Note: the timing in this memory table (median about 11 ms) differs from the 09 table (median about 67 ms) because the sketches are different and the 09 total includes waiting for the other board. Do not compare numbers across the two tables.
