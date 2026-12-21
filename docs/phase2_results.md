# Phase 2 results: 16-byte nonce (baseline) versus 13-byte nonce (modified)

Every value below is marked as measured, estimated or pending. Nothing is mixed.

## What changed

Only the nonce length: 16 bytes to 13 bytes. IDs (2 bytes), tags (16 bytes), key, AES-128-CMAC and all test conditions are unchanged.

|Message|Contents|16-byte nonce|13-byte nonce|
|-|-|-|-|
|1 (A to B)|ID\_A + N\_A|18 bytes|15 bytes|
|2 (B to A)|ID\_B + N\_B + TAG\_B|34 bytes|31 bytes|
|3 (A to B)|TAG\_A|16 bytes|16 bytes|
|**Total**||**68 bytes**|**62 bytes**|

Communication saved: 6 bytes per handshake = 8.8 percent (calculated from the message formats, verified by the sketch constants).

## Measured: handshake memory and time (Board A, 30 runs, 30 of 30 successful)

Sources: 16-byte memory run (folder `10\_baseline\_auth\_memory`) and 13-byte runs (folder `11\_phase2\_13byte\_nonce/Board\_A\_13B` with `Board\_B\_13B`).

|Measure|16-byte|13-byte (run 2)|13-byte (run 1)|
|-|-|-|-|
|Successful handshakes|30 of 30|30 of 30|30 of 30|
|Time median (us)|11,035|7,998|6,531|
|Time mean (us)|13,440|10,150|8,341|
|Time min / max (us)|6,122 / 32,804|6,208 / 26,728|6,028 / 19,050|
|TCP socket heap, max (bytes)|1,256|1,256|1,008|
|Extra heap during handshake, max (bytes)|3,320|3,320|3,316|
|Peak stack used (bytes)|2,068|2,040|2,044|
|Free heap lost over the test (bytes)|4,588|4,588|4,348|
|Lowest free heap since boot (bytes)|168,752|168,936|168,772|
|Flash used by sketch, Board A (bytes)|896,272|896,240|896,240|
|Free heap before the first run (bytes)|not captured|186,644|not recorded here|
|Free heap after the 130 s wait (bytes)|**not measured; ESTIMATE about 186,2xx to 186,3xx**|186,280|not recorded here|

Heap after the wait: in 13-byte run 2, free heap was 186,280 bytes after the wait, compared with 186,644 before the first run, so about 364 bytes were not recovered. The 16-byte reading was not captured. The 16-byte figure in the table is an estimate based on the 13-byte run (same code, boards and Wi-Fi stack, only the nonce size differs). It is not a measurement and must be replaced by the real reading once the 16-byte sketch is re-run with `RELEASE\_WAIT\_S 130`.

## How to read the time rows

The two 13-byte runs differ from each other by about 1.5 ms in the median. That is as large as the difference between the 13-byte and 16-byte runs. AES-CMAC itself takes well under 1 ms, so 3 fewer bytes cannot explain a gain of several milliseconds. The variation comes from Wi-Fi and TCP timing.

**Conclusion on time: no reliable change. Do not claim the 13-byte version is faster.**

## Runs not to be reported

The first Board B output contains 15 runs with ok = 0 and about 3,000,000 us each. These are 3-second timeouts from a failed first attempt, before the client ran correctly. They are excluded. The server's "socket cost" column shows unsigned-underflow values because the server reads idle heap before it accepts a connection; use the client's socket figure.

## Estimated (not measured): transmit energy saved

Method: marginal TX energy from the 09 baseline (Board A 0.690 mJ for 38 bytes sent, Board B 0.447 mJ for 32 bytes sent), scaled per byte.

|Board|Per-byte TX energy|Bytes saved|Estimated saving|
|-|-|-|-|
|A|0.690 / 38 = 0.0182 mJ|3|about 0.054 mJ|
|B|0.447 / 32 = 0.0140 mJ|3|about 0.042 mJ|
|**Total**||6|**about 0.10 mJ per handshake**|

That is roughly 0.3 percent of the full-window estimates in the 09 baseline (about 22.8 mJ on A and 10.2 mJ on B). Energy uses datasheet currents (3.3 V, TX 240 mA, RX 100 mA); it is not metered. The real saving is probably smaller, since short packets are dominated by fixed overhead.

## Measured: estimated energy per handshake (energy pair)

Energy is calculated from the measured timing and datasheet currents (3.3 V, TX 240 mA, RX 100 mA). It is not metered. Values are the average per handshake over the 30 runs of each test.

|Measurement|16-byte nonce|13-byte nonce|
|-|-|-|
|Client, run 1|3.285132 mJ|3.567236 mJ|
|Client, run 2|3.938422 mJ|3.822069 mJ|
|**Client average**|3.285132 mJ |3.694653 mJ |
|Server average|3.686377 mJ|3.423124 mJ |

How to read this:

* These values come from the energy sketches and are not comparable with the 09 baseline values (about 22.8 mJ and 10.2 mJ), which come from a different sketch with a different measurement window.
* The 13-byte client average is higher than the 16-byte one (3.69 versus 3.29 mJ). The two 13-byte runs differ from each other by about 0.25 mJ, and the 16-byte value is a single run, so this gap is within the run-to-run variation seen so far.
* Energy here is calculated from time, and time is dominated by Wi-Fi waiting. The estimated saving from 6 fewer bytes (about 0.1 mJ) is smaller than this run-to-run variation, so it cannot be observed.
* **Conclusion on energy: no energy saving was demonstrated. I am not claiming that the 13-byte nonce saves energy.**



## Security tests for the 13-byte version

|Test|Result|
|-|-|
|Fake device (wrong key)|Passed|
|Replay|Passed|
|Modified message|Passed|

Nonce security note: a 13-byte nonce has 104 random bits. It is used only for freshness, and the 128-bit key and 128-bit tag are unchanged.

## Summary for the presentation

* Measured: communication reduced from 68 to 62 bytes (8.8 percent); 30 of 30 handshakes succeed; memory (heap, stack, flash) unchanged.
* Measured: 13-byte heap recovery after the 130 s wait, all but 364 bytes returned.
* Measured: handshake time shows no reliable change (differences are within Wi-Fi variation).
* Measured (calculated from timing): client energy per handshake 3.29 mJ (16-byte, one run) and 3.69 mJ (13-byte, two runs). No energy saving demonstrated; the difference is within run-to-run variation.
* Estimated: about 0.1 mJ transmit energy saved per handshake from 6 fewer bytes, far below what the measurements can resolve.
* Estimated: 16-byte free heap after the wait, about 186,2xx to 186,3xx bytes (not measured).

