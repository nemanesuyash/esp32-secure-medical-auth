# 11 - Phase 2: improved authentication (in progress)

Goal: change the cryptographic algorithm itself so the 3-message AES-CMAC mutual authentication needs less time,
energy, bytes or memory than the baseline (folders 06-10). Wi-Fi or network waiting delays are not counted as an
improvement.

## Candidate modifications

|#|Modification|What changes|Status|
|-|-|-|-|
|1|Nonce length (16 -> 13 bytes)|Fewer bytes in Message 1 and Message 2|In progress: 16-byte reference (11A/11B) and 13-byte variant (12A/12B)|
|2|Tag length (16 -> 8 bytes)|Smaller Message 2 and 3 (NIST minimum 64 bits)|Planned|
|3|MAC construction|Shorter MAC input, reuse of AES setup|Planned|
|4|Key derivation|Fresh session key per session|Planned|
|5|Authenticated encryption of medical data|Also needed in the baseline|Planned|

## Sketches in this folder

|Sketch|Board|Nonce|Purpose|
|-|-|-|-|
|`11B\\\_nonce16\\\_energy\\\_server\\\_board\\\_B/`|B (server, upload FIRST)|16 bytes|Reference run: same as baseline nonce size, measured with the Phase 2 test sketch|
|`11A\\\_nonce16\\\_energy\\\_client\\\_board\\\_A/`|A (client, upload SECOND)|16 bytes|Matching client for 11B|
|`12B\\\_nonce13\\\_energy\\\_server\\\_board\\\_B/`|B (server, upload FIRST)|13 bytes|Improved variant: shorter nonce|
|`12A\\\_nonce13\\\_energy\\\_client\\\_board\\\_A/`|A (client, upload SECOND)|13 bytes|Matching client for 12B|

Always use a matched pair (11A with 11B, 12A with 12B). Do not mix versions. Only `NONCE\\\_LEN` (and the banner text)
differs between the 11 and 12 sketches.

## Message sizes (2-byte IDs, 16-byte tags)

|Message|Contents|16-byte nonce|13-byte nonce|
|-|-|-|-|
|1 (A to B)|ID\_A + N\_A|18 bytes|15 bytes|
|2 (B to A)|ID\_B + N\_B + TAG\_B|34 bytes|31 bytes|
|3 (A to B)|TAG\_A|16 bytes|16 bytes|
|Total||68 bytes|62 bytes|

## Fixed test conditions

|Setting|Value|
|-|-|
|ID / tag length|2 / 16 bytes|
|Nonce length|16 bytes (reference), 13 bytes (variant)|
|Runs per test|30|
|Wait between tests|130 s|
|Wi-Fi sleep|Off|
|TX power|11 dBm|
|TCP port|5000|

Every variant must be measured with the same sketch structure and these same conditions, as in folders 08-10.

## Energy estimate

Estimated, not measured with a meter: 3.3 V, TX current 240 mA, RX current 100 mA (datasheet values).
RX-equivalent time is the total handshake time minus TX time, so it includes waiting for the other board.
Use it to compare variants with each other, not as an absolute figure.

## Output format

CSV header printed by the server:

&#x20;   run,ok,total\_us,tx\_us,rx\_equiv\_us,cpu\_us,cpu\_cycles,energy\_mJ



A summary block follows with average TX time, RX-equivalent time, CPU time and energy per handshake.

## Results

Results go in `docs/phase2\\\_results.md`. Security tests (fake device, replay, modified message) must be repeated for
the 13-byte variant and recorded in `docs/security\\\_analysis.md`, together with the reasoning for why a 13-byte
(104-bit) nonce is still enough for freshness.

## Secrets

Use your own 16-byte PSK locally. Do not commit the real key.



