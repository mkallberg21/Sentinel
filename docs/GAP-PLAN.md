# Closing the gaps in the competitive brief

The executive brief of 13 December 2026 listed where Sentinel loses today. This is the plan for each one: what is built, what is being built, and what needs something other than code. Status words: **built** (in the code with tests), **next** (designed, not built), **outside** (needs an account, a partner, money or a decision).

| Shortcoming in the brief | Plan | Status |
|---|---|---|
| No device protection ("antivirus" expectations) | Device safety: remote-access tools, banking-malware permissions, root, screen lock, updates, malware protection, firewall, disk encryption, with a scam-in-progress alarm when remote access or screen sharing coincides with a call (docs/SHIELD.md) | **Built** on Android, desktop and the shared core |
| No identity or credential monitoring | Password breach check by k-anonymity through the service and the oblivious relay (docs/SHIELD.md) | **Built** (desktop, Android, service) |
| | Email address breach alerts | **Outside**: the Have I Been Pwned email API needs a paid key and a domain or account verification model; data broker removal needs a partner |
| Proof only works for enrolled banks | Keep pattern checks strong for everyone else (current: 88% of real phishing texts flagged, 0.3% of genuine warned); add the device-takeover signals, which do not depend on the bank | **Built** (device safety); bank enrollment is **outside** (pilot) |
| Voice clones: behind on detection | Lead with proof (a cloned voice from an unrecorded call is NOT CONFIRMED). For detection: v6 training with real room and phone-line speech, chosen to fix the v5 false alarms (3% to 16% of real speech), then a smaller model for phones. Keep it a single check on audio, never combined with the calling number or call content (patent US20260222486A1) | **Next**; a GPU run costs about 7 USD and needs a new unseen test generator |
| No spam blocking at network scale | Do not copy Hiya's call database. Reported numbers already count privately across users; device safety catches the takeover that spam lists miss | **Built** (threshold reports); scale is **outside** (users) |
| No insurance or restoration | A verified contact guarantee with an insurer; restoration through a partner | **Outside** |
| Not audited; open review findings | Fixes for 8 of 17 findings are in PRs #3, #4 and #5; signed enrollment links (SR-04) await a decision; device integrity (SR-09) needs Play Integrity and App Attest | **Next** and **outside** |
| No iPhone on a real phone | Needs the Apple Developer account | **Outside** |
| No customers or distribution | Pilot institution, Play listing (D-U-N-S, counsel), App Store | **Outside** |

## Order of the next builds

Done in this round: warnings at the moment of the scam (Android at ring time, desktop when the call voice check starts) and iPhone device safety (screen sharing during a call, passcode, jailbreak signs).

Also done: signed remote-access catalogue updates (a registry release adds tools without an app release).

1. Voice v6 data and training plan, for approval before any GPU spend.
2. Email address breach alerts, if a breach data licence is bought.
