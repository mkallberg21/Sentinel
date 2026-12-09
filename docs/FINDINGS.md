# Findings register

Problems found in our own work, open or fixed, with evidence. A fix is recorded with the commit and the test that proves it.

| ID | Found | What | Status |
|---|---|---|---|
| F-1 | CI, Windows MSVC runner, three runs in a row | The `PartialZero` fault (erase only half of the used arena) settled with "0 non-zero bytes" in the read-back, so the injected fault was not caught. Local Windows GNU builds, Linux and Apple Silicon caught it every time (36,512 residue bytes). The first run's probe could have been optimized away; the probe was then made volatile, and the third run still failed. The next run, which added a read-only count of non-zero bytes before erasure, passed. Not explained. | **Open.** The fault-injection build now records `pre_erasure_nonzero` in every report, so a recurrence shows whether the data was there to miss. Until explained, do not rely on Windows CI alone for the erasure claim |
| F-2 | CI, Android 14 emulator | `mlock` of the 4 MB intake arena fails on Android (`RLIMIT_MEMLOCK`, 64 KB for apps), so inspection memory on Android was wiped and read back but not locked against paging | Fixed in this commit: the gate falls back to a 56 KB arena the OS will lock; the largest inspection in the scam library uses about 6 KB. Items larger than the arena are held. Verify on a real phone |
| F-3 | Held-out scam set | The word-list claim and stage detection caught 46% of held-out scams with 9% false alarms, against 100% and 0% on the set it was tuned on | Improved, still open: with the on-device model, 92% and 90% caught on two held-out sets, 9% and 10% false alarms (docs/MODEL.md). Synthetic only; open until measured on pilot data |
