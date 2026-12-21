# 10\_baseline\_auth\_memory - Memory measurement (one sketch for BOTH boards)

Measures static memory (flash, RAM) and runtime memory (heap, stack) of the baseline
3-message AES-CMAC handshake with a 16-byte nonce. The same sketch runs on both boards;
a role line at the top selects client or server.

Keep your latest working sketch (the version with the 30-run summary and the stack task)
inside this folder. The Arduino IDE needs the sketch folder and its .ino file to share a name.

## Role selection

|Board|Role line at the top of the sketch|
|-|-|
|Board B (server) - upload FIRST|`// #define ROLE\_CLIENT` and `#define ROLE\_SERVER`|
|Board A (client) - upload SECOND|`#define ROLE\_CLIENT` and `// #define ROLE\_SERVER`|

## Settings used

|Setting|Value|
|-|-|
|`FORCE\_REPROVISION`|1 (rewrites the demo key and IDs into NVS at every start)|
|`NUM\_RUNS`|30|
|`RELEASE\_WAIT\_S`|130 (set 0 to skip the wait)|

Use your own 16-byte `PSK\_DEFAULT`; do not commit the real key.

## Protocol used by this sketch

2-byte IDs, 16-byte nonces, 16-byte tags, one label byte inside the MAC input (not sent).
Message sizes: 18 + 34 + 16 = 68 bytes. This is the reference that the 13-byte nonce
version in `../11\_phase2\_13byte\_nonce/` is compared against (62 bytes).

## What it records

|Item|Where it comes from|
|-|-|
|Flash and static RAM|Arduino IDE compile output, once per role|
|Handshake time|Printed per run and in the 30-run summary (Board A)|
|Extra heap during handshake, TCP socket heap|Printed in the summary|
|Peak stack used by handshake|Measured in the handshake task|
|Free heap after the 130 s wait|Printed after the wait|

## Measured results (16-byte nonce, Board A, 30 runs)

|Parameter|Value|
|-|-|
|Handshake time, median|11,035 us|
|Handshake time, mean|13,440 us|
|Handshake time, min / max|6,122 us / 32,804 us|
|Peak stack used|2,068 bytes|
|Extra heap during handshake (max)|3,320 bytes|
|Heap used by TCP socket (max)|1,256 bytes|
|Free heap lost over the whole test|4,588 bytes|
|Lowest free heap since boot|168,752 bytes|
|Flash (client)|896,116 bytes (68%)|
|Static RAM (client)|46,952 bytes (14%)|
|Free heap after the 130 s wait|about 186,2xx to 186,3xx bytes (see open item)|

Full tables: `../docs/baseline\_results.md`. Comparison with the 13-byte version:
`../docs/phase2\_results.md`.

Note: these handshake times come from this memory sketch and are not comparable with the
timing table of sketch 09 (median about 67 ms), which is a different sketch and includes waiting time.

## Open item

The free-heap reading after the 130-second wait was captured for the 16-byte run
(it was captured for the 13-byte run: 186,644 bytes before, 186,280 after).
Run this sketch with `RELEASE\_WAIT\_S 130`, record the value, and add it to
`../docs/baseline\_results.md`.

value (ESTIMATE): the 13-byte run recovered all but 364 bytes
(186,644 before, 186,280 after). The 16-byte sketch uses the same code, boards and Wi-Fi
stack, so the post-wait free heap is a few hundred bytes below the
pre-run value, roughly 186,2xx to 186,3xx bytes.

