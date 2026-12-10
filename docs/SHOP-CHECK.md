# Shop Check (scam stores)

Scam stores, mostly advertised on Facebook and Instagram, copy a brand's name or invent a homely one ("Cozy Valley Boutique"), tell a "we're closing after 23 years" story, promise 70 to 90% off, and take the money without sending anything (or send junk). Shop Check flags them when the user opens the store, and lets users report them so the next person is warned.

## Where it runs

| Surface | What happens |
|---|---|
| Desktop browsers (Link Guard extension) | Every address is checked before the page loads (brand lookalikes, reported stores). On pages that look like a store (a cart or checkout button and prices), the page's title, visible text and checkout destinations go to the Sentinel app on this computer and are scored there. Danger: the store is replaced by a warning with the reasons, the brand's real site and a Report button. Caution: a banner at the bottom of the page, which stays usable |
| Desktop app | "Check a message or link" scores a pasted store link, with a Report button |
| Phones | Not wired yet. Facebook and Instagram open links in their own in-app browser, which no other app can inspect; the path there is Share, then Sentinel (Android has the share screen; iOS needs the share extension). The engine call (`check_shop`) is in the FFI |
| Safari | Not wired yet (the Safari handler answers link checks only) |

Nothing is sent to a server to check a store. Page text goes only to the app on the same computer, is checked inside the erasure gate and is not kept.

## Signals

| Signal | Weight |
|---|---|
| The address uses a known brand's name but is not the brand's site (`yeti-clearance.shop`) | decisive on a store page; with only a link, decisive when the address also looks throwaway, else a caution |
| Reported by enough different Sentinel users | decisive |
| Payment only by Zelle, Venmo, Cash App, crypto or wire (no card or PayPal) | 3 |
| "Closing down", "retiring", "going out of business" story | 2 |
| 70% off or more | 2 |
| Contact address at a free mail provider | 2 |
| Checkout goes to an unrelated site (known payment processors excepted) | 2 |
| Countdown or "today only" pressure | 1 |
| Address typical of throwaway stores (cheap top-level domains, `outlet`, `clearance`, several hyphens) | 1 |

A store page scoring 5 or more is stopped; 3 or 4 gets a caution. The brand list is a starter list of 32 commonly copied brands and their main sites (`crates/sentinel-core/src/shop.rs`); it is to become a signed list distributed like the institution registry, which brands could join.

## Reporting (threshold intel, step S10)

The Report button sends the relay one signed report: a keyed fingerprint of the site (no path, no page) and a signature by a key this device uses only for reports. A store is published only when `threshold` different reporter keys (3 by default) have reported it; devices then download the list and flag every page of that store. No report says who sent it and the relay keeps no accounts.

Limits, stated plainly:
- Reporter keys are free to create, so one determined person could create several. Production needs device attestation (Play Integrity, App Attest) before a report counts. Not built.
- The relay operator holds the fingerprint key and could test guesses; the list is not a readable list of addresses, but the operator is trusted not to look. The oblivious relay (so the operator also cannot see IP addresses) is not built.
- Each reporter key may file 20 reports a week; reports older than 8 weeks stop counting.

## Measured accuracy (synthetic, estimate)

`scripts/gen-shop-library.py` writes 150 scam and 150 genuine store pages for tuning (`shop-library.jsonl`) and a held-out set with different wording, brands, domains and mixes (`shop-holdout.jsonl`). The same author wrote the rules and both sets, so these are estimates, not field accuracy.

| Held-out set | Result |
|---|---|
| Scam stores flagged (warning or caution) | 140 of 150 (93%) |
| Scam stores stopped outright | 114 of 150 (76%) |
| Scam stores missed | 10, all homely-named stores on `.com` showing a single sign |
| Genuine stores stopped | 0 of 150 |
| Genuine stores given a caution | 10 of 150 (7%): small handmade shops with a Gmail contact and "today only" |

## Tests

- `cargo test -p sentinel-core shop`: lookalikes (and look-alike words that are not brands: `coachingpro`, `pineapple`, `legoland`), scoring, reports, and the library rates (tuning set asserted, held-out printed).
- `cargo test -p sentinel-relay-svc`: publish only at the threshold; a repeated reporter counts once; forged, stale and flooding reports refused; the published list turns a store into a warning on the device.
- `node browser-extension/e2e/run.mjs`: a real Chromium with the extension and the app: a YETI lookalike is stopped before loading and the warning links to yeti.com; a no-brand scam store is stopped after its page is read; a genuine store loads untouched; a weaker store gets the banner.
- `sentinel-desktop --shop-check <relay>`: report, publish, and every page of the store is then flagged.

## Not built yet

- Domain age (a store registered last week), through the oblivious relay.
- The lookalike watch: scanning new certificates and domain registrations for brand lookalikes so they are flagged before the ads run.
- Phone share flow and Safari, signed brand list, device attestation for reports.
