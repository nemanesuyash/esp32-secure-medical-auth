# Security analysis: 13-byte nonce versus 16-byte nonce

## What changed

Only the nonce length: 128 bits (16 bytes) to 104 bits (13 bytes). The key (128-bit pre-shared), the tag (128-bit AES-CMAC),
the IDs and the label bytes 0x02 and 0x03 are unchanged.

## What the nonce is for

The nonce is not secret and is not a key. It only has to be fresh, meaning it does not repeat across sessions, so a recorded
handshake cannot be replayed. Each side contributes its own nonce (N\_A from the client, N\_B from the server), and both nonces
are inside both tags. A replay therefore needs the old N\_A and the old N\_B to appear together again.

## Repetition probability (calculated)

For n sessions with random 104-bit nonces, the chance that a given side repeats some earlier nonce is at most
n \* (n - 1) / 2^105 (birthday bound).

|Sessions n|Approximate repeat probability (one side)|
|-|-|
|1,000 (2^10)|2^-85|
|1,000,000 (2^20)|2^-65|
|1,000,000,000 (2^30)|2^-45|

For comparison, a 128-bit nonce gives 3 more bits of margin per side. A repeat of both nonces together is far less likely
than either alone. For a medical node that authenticates occasionally, 104 bits is far more than needed for freshness.

## What the nonce length does not weaken

|Property|Depends on|Changed?|
|-|-|-|
|Forging a tag without the key|128-bit key and 128-bit CMAC tag|No|
|Mutual authentication (both directions)|Tags Tb (label 0x02) and Ta (label 0x03)|No|
|Reflection attack|Different labels and ordered IDs in each tag|No|
|Replay|Fresh N\_A and N\_B each session|Slightly less margin, still negligible|

## Limits of this design (honestly)

1. Pre-shared key only: if the key is extracted from a board, both boards are compromised.
2. No session key is derived and the medical data is not yet encrypted in this handshake; the handshake only authenticates.
3. Nonce quality depends on the ESP32 hardware random generator (`esp\_fill\_random`). It is a strong source when Wi-Fi is active.
4. The 13-byte nonce is a small gain (6 bytes, 8.8 percent less traffic). It is a trade-off analysis, not a claim of a stronger protocol.

## Security tests on the 13-byte version

Repeat the three baseline tests on the 13-byte sketches and record the output here.

|Test|Expected result|Status|
|-|-|-|
|Fake device (wrong key, one bit different)|Tag rejected, handshake fails|test passed|
|Replay (recorded Msg3 reused in a new session)|Rejected, because N\_B differs|test passed|
|Modified message (one byte changed in Msg2, then Msg3)|Rejected|test passed|



