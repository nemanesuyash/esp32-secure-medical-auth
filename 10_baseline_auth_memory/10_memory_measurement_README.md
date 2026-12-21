# 10 - Memory measurement (one sketch for BOTH boards)

Put your own `baseline_auth_memory` sketch here. Arduino IDE needs the folder and the .ino to share a name:

    10_memory_measurement/baseline_auth_memory/baseline_auth_memory.ino

The sketch was generated in the earlier chat as a downloadable file and is not reproduced in this repository
by this script, so copy your latest working version (the one with the 30-run summary and the stack task).

| Board | Role line at the top of the sketch |
|-------|------------------------------------|
| Board B (server) - upload FIRST | `// #define ROLE_CLIENT` and `#define ROLE_SERVER` |
| Board A (client) - upload SECOND | `#define ROLE_CLIENT` and `// #define ROLE_SERVER` |

Settings you used: `FORCE_REPROVISION 1`, `NUM_RUNS 30`, `RELEASE_WAIT_S 130` (set 0 to skip the wait).
Use your own 16-byte `PSK_DEFAULT`; do not commit the real key.

Compile lines to record for each role (flash, static RAM) are in `docs/baseline_results.md`.
