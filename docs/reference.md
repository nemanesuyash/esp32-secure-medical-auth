# Supporting Evidence for Estimated and External Values

Project: Secure and Energy Efficient Communication Framework for ESP32 Based Medical Nodes
(AES-CMAC mutual authentication, 16-byte vs 13-byte nonce).

This document lists every value in the project that is not a direct Serial Monitor measurement:
datasheet currents, standard references, calculated figures and estimates. For each one it states
the source, the calculation, and what may and may not be claimed.

## Status labels used

|Label|Meaning|
|-|-|
|MEASURED|Printed by your own sketch on the real boards (timing, heap, stack, flash).|
|DATASHEET|Taken from the manufacturer's datasheet (Espressif ESP32).|
|STANDARD|Defined in a public standard (RFC, NIST, FIPS).|
|CALCULATED|Derived by arithmetic from measured, datasheet or standard values.|
|ESTIMATE|A prediction or assumption. Never present it as a measurement.|

## 1\. Index of all external or estimated items

|#|Item|Label|Section|
|-|-|-|-|
|1|Wi-Fi transmit current 240 mA, receive current 100 mA|DATASHEET (used as assumption)|2|
|2|Supply voltage 3.3 V|DATASHEET (operating range 3.0 to 3.6 V)|2|
|3|Energy per handshake in mJ|CALCULATED from measured time and items 1, 2|3|
|4|Energy saved by 13-byte nonce (about 0.1 mJ)|ESTIMATE|5|
|5|Free heap after 130 s wait, 16-byte run (about 186,2xx to 186,3xx)|ESTIMATE|6|
|6|AES-CMAC algorithm and test vector|STANDARD (RFC 4493, NIST SP 800-38B)|7|
|7|AES block size 128 bits, 10 rounds for AES-128|STANDARD (FIPS 197)|7|
|8|CMAC input blocks: 3 (16-byte) vs 2 (13-byte)|CALCULATED|7|
|9|Nonce collision probability about 2^-65 after 10^6 sessions|CALCULATED|8|
|10|Message sizes 68 and 62 bytes, saving 8.8 percent|CALCULATED from message formats|9|
|11|ECC key sizes and ECDH (comparison only, not implemented)|STANDARD|10|

## 2\. Datasheet values used for the energy model

**Source:** Espressif, ESP32 Series Datasheet, table "RF Power-Consumption Specifications"
(listed as Table 17 in datasheet v3.8; the table number can differ between versions).
Official PDF: https://www.espressif.com/sites/default/files/documentation/esp32\_datasheet\_en.pdf

|Mode (datasheet row)|Nominal current|
|-|-|
|Transmit 802.11b, DSSS 1 Mbps, POUT = +19.5 dBm|240 mA|
|Transmit 802.11g, OFDM 54 Mbps, POUT = +16 dBm|190 mA|
|Transmit 802.11n, OFDM MCS7, POUT = +14 dBm|180 mA|
|Receive 802.11b/g/n|95 to 100 mA|
|Modem-sleep, CPU at 240 MHz (dual core)|30 to 68 mA|

The same values are reproduced on the Deneyap documentation page
https://deneyapkart.org/en/docs/guc-tuketimi-esp32-2, which was used to check the numbers.
**Open the official PDF yourself before the viva and take a screenshot of the table page.**

**What was used:** TX = 240 mA and RX/waiting = 100 mA. The 240 mA is the datasheet's highest
transmit row (802.11b at +19.5 dBm). The 100 mA is the upper end of the 95 to 100 mA receive range.
The supply voltage of 3.3 V is inside the module's 3.0 to 3.6 V operating range
(ESP32-WROOM-32 datasheet).

> \*\*Honest limitation:\*\* the sketches set Wi-Fi TX power to 11 dBm, and the data link is 802.11n,
> whose datasheet row is 180 mA at +14 dBm. The real transmit current is therefore probably lower
> than 240 mA. The assumption is on the high side, but it is the same for the 16-byte and the
> 13-byte test, so it does not change the comparison. Transmit time is only about 1 to 1.5 ms of a
> handshake, so it affects the absolute mJ value only slightly. State it as "datasheet-based
> assumption, applied equally to both versions".

## 3\. The energy model (CALCULATED)

**Formula used in the energy sketches:**

Energy = 3.3 V x (0.240 A x TX time + 0.100 A x remaining time)

The sketch measures the total time and the time spent in the send call; the remaining time is the
total minus the TX time. (Confirm the exact expression against the energy calculation in the sketch.)

**Consistency check 1: marginal TX energy.** The extra power during sending is
(240 - 100) mA = 0.14 A at 3.3 V. Using the measured TX times from the 09 baseline:

|Board|Measured TX time|3.3 V x 0.14 A x TX time|Value reported in 09|
|-|-|-|-|
|A (client)|1.49 ms|0.462 W x 1.49 ms = 0.688 mJ|0.690 mJ|
|B (server)|0.97 ms|0.462 W x 0.97 ms = 0.448 mJ|0.447 mJ|

The results agree, so the formula and the currents are applied consistently.

**Consistency check 2: energy implies a time.** At 100 mA and 3.3 V the power is 0.33 W, so energy
divided by 0.33 W gives the handshake time:

|Measurement|Energy|Implied time (energy / 0.33 W)|
|-|-|-|
|16-byte client|3.285 mJ|about 10.0 ms|
|13-byte client, average of two runs|3.695 mJ|about 11.2 ms|
|16-byte server|3.686 mJ|about 11.2 ms|

These times are in the same range as the memory-run medians (7 to 11 ms), which confirms that the
energy figure follows the measured handshake time.

## 4\. Measured energy values and what they show

|Measurement|16-byte nonce|13-byte nonce|
|-|-|-|
|Client run 1|3.285132 mJ|3.567236 mJ|
|Client run 2|not recorded|3.822069 mJ|
|Client average|3.285132 mJ (one run)|3.694653 mJ (two runs)|
|Server average|3.686377 mJ|not recorded|

The 13-byte client average is higher by about 0.41 mJ, but the two 13-byte runs differ from each
other by about 0.25 mJ and the 16-byte value is a single run. Because the energy is calculated from
time and the time is dominated by Wi-Fi waiting, the difference is within run-to-run variation.

* **Allowed claim:** no energy saving was demonstrated.
* **Not allowed:** "the 13-byte nonce saves energy" or "the 13-byte nonce costs more energy".

## 5\. Estimated transmit-energy saving (ESTIMATE)

Method: marginal TX energy from the 09 baseline divided by the bytes sent, then multiplied by the
3 bytes saved in each sending message.

|Board|Per-byte TX energy|Bytes saved|Estimated saving|
|-|-|-|-|
|A|0.690 mJ / 38 bytes = 0.0182 mJ|3|about 0.054 mJ|
|B|0.447 mJ / 32 bytes = 0.0140 mJ|3|about 0.042 mJ|
|Total||6|about 0.10 mJ per handshake|

This is roughly 0.3 percent of the full-window energy in the 09 baseline (22.8 mJ on A, 10.2 mJ on B).
Short packets are dominated by fixed overhead, so the real saving is probably smaller. It is far
below the run-to-run variation, so it cannot be seen in the measurements.

## 6\. Free heap after the 130 s wait, 16-byte run (ESTIMATE)

The 13-byte run measured 186,644 bytes before the first run and 186,280 bytes after the wait
(364 bytes not recovered). The 16-byte sketch has the same code, boards and Wi-Fi stack, so the
post-wait value is expected to be a few hundred bytes below its pre-run value, about 186,2xx to
186,3xx bytes. This is an inference from one run. Replace it with the real reading by running the
16-byte sketch with `RELEASE\_WAIT\_S 130`.

## 7\. Cryptographic references (STANDARD and CALCULATED)

|Item|Reference|Use in the project|
|-|-|-|
|AES-CMAC algorithm|RFC 4493, The AES-CMAC Algorithm (IETF, 2006). https://www.rfc-editor.org/rfc/rfc4493|Tag generation and verification in the handshake|
|CMAC specification|NIST SP 800-38B, Recommendation for Block Cipher Modes of Operation: The CMAC Mode for Authentication|Official NIST definition of the same algorithm|
|AES cipher|NIST FIPS 197, Advanced Encryption Standard. Block 128 bits; key 128/192/256 bits; 10/12/14 rounds|AES-128 with a 16-byte key|
|Test vector|RFC 4493: key 2b7e1516 28aed2a6 abf71588 09cf4f3c; 16-byte message 6bc1bee2 2e409f96 e93d7e11 7393172a; CMAC 070a16b4 6b4d4144 f79bddd9 d04a287c|Proves the implementation is correct (run on the real board)|
|mbedtls\_cipher\_cmac()|mbedTLS library, header mbedtls/cmac.h, included in the ESP32 Arduino core|One-call CMAC computation in the sketches|

**CMAC input blocks (CALCULATED).** Input = 1 label byte + 2-byte ID + 2-byte ID + two nonces.

|Version|Input length|16-byte blocks|AES calls per tag|
|-|-|-|-|
|16-byte nonce|1 + 2 + 2 + 16 + 16 = 37 bytes|3 (16, 16, 5)|3 plus 1 for subkey generation|
|13-byte nonce|1 + 2 + 2 + 13 + 13 = 31 bytes|2 (16, 15)|2 plus 1 for subkey generation|

This saving of one AES block per tag is calculated from the message format. It is real but tiny,
because the ESP32 has hardware AES and the measured CPU time is about 0.3 ms per handshake.

## 8\. Nonce security calculation (CALCULATED)

A 13-byte nonce has 104 random bits (2^104 = about 2.03 x 10^31 values). For n sessions, the chance
that any two random nonces collide (birthday bound) is about n^2 / 2 / 2^104.
For n = 10^6 sessions: (10^12 / 2) / 2.03 x 10^31 = about 2.5 x 10^-20, which is about 2^-65.

The nonce only provides freshness. The 128-bit key and the 128-bit tag are unchanged, so forging a
tag still needs the key. Limits to state yourself: this assumes the hardware random generator is
uniform; the pre-shared key is a single point of failure; the handshake authenticates only and does
not encrypt data.

## 9\. Communication saving (CALCULATED)

|Message|16-byte nonce|13-byte nonce|
|-|-|-|
|1: ID\_A + N\_A|2 + 16 = 18|2 + 13 = 15|
|2: ID\_B + N\_B + TAG\_B|2 + 16 + 16 = 34|2 + 13 + 16 = 31|
|3: TAG\_A|16|16|
|**Total**|**68 bytes**|**62 bytes**|

Saving = 6 / 68 = 8.8 percent per handshake.

## 10\. ECC comparison values (STANDARD, not implemented)

ECC was discussed only as an alternative. For the NIST P-256 curve, a private key is 32 bytes and an
uncompressed public key is 64 bytes (two 32-byte coordinates). The shared secret is the
x-coordinate of dA x QB (ECDH, NIST SP 800-56A), and a key derivation function turns it into an AES
key. Public keys of this size would greatly increase the 62-byte handshake. No ECC timing or energy
was measured on the boards, so do not quote any.

## 11\. What you may and may not claim

|May claim|May not claim|
|-|-|
|Communication reduced from 68 to 62 bytes (8.8 percent).|That the 13-byte nonce is faster.|
|30 of 30 handshakes succeed; heap, stack and flash unchanged.|That the 13-byte nonce saves (or costs) energy.|
|Energy is estimated from measured time and datasheet currents.|That energy was measured with a meter.|
|AES-CMAC matches the RFC 4493 test vector (once run on the board).|That the handshake encrypts data; it only authenticates.|
|The 0.1 mJ saving is an estimate far below measurement noise.|Any ECC performance number.|

## 12\. Reference list

* Espressif Systems, ESP32 Series Datasheet. https://www.espressif.com/sites/default/files/documentation/esp32\_datasheet\_en.pdf
* Espressif Systems, ESP32-WROOM-32 Datasheet (operating voltage 3.0 to 3.6 V, minimum supply current 500 mA). https://www.espressif.com/sites/default/files/documentation/esp32-wroom-32\_datasheet\_en.pdf
* Deneyap documentation, Power Consumption (ESP32), mirror of the datasheet power table. https://deneyapkart.org/en/docs/guc-tuketimi-esp32-2
* J. Song, R. Poovendran, J. Lee, T. Iwata, RFC 4493, The AES-CMAC Algorithm, IETF, June 2006. https://www.rfc-editor.org/rfc/rfc4493
* NIST SP 800-38B, Recommendation for Block Cipher Modes of Operation: The CMAC Mode for Authentication.
* NIST FIPS 197, Advanced Encryption Standard (AES).
* NIST SP 800-56A, Recommendation for Pair-Wise Key-Establishment Schemes Using Discrete Logarithm Cryptography.

