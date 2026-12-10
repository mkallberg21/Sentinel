# Shop Check (scam stores)

Scam stores, mostly advertised on Facebook and Instagram, copy a brand's name or invent a homely one ("Cozy Valley Boutique"), tell a "we're closing after 23 years" story, promise 70 to 90% off, and take the money without sending anything (or send junk). Shop Check flags them when the user opens the store, and lets users report them so the next person is warned.

## Where it runs

| Surface | What happens |
|---|---|
| Desktop browsers (Link Guard extension) | Every address is checked before the page loads (brand lookalikes, reported stores). On pages that look like a store (a cart or checkout button and prices), the page's title, visible text and checkout destinations go to the Sentinel app on this computer and are scored there. Danger: the store is replaced by a warning with the reasons, the brand's real site and a Report button. Caution: a banner at the bottom of the page, which stays usable |
| Desktop app | "Check a message or link" scores a pasted store link, with a Report button |
| Android | Facebook and Instagram open links in their own in-app browser, which no other app can read. Two ways in: **Share, then Sentinel** (the share screen checks the link, shows the reasons and the real store, and can report it), and **"Check with Sentinel"** offered as an app for web links (Facebook and Instagram's "Open in external browser"): a safe link goes straight on to the browser, a scam store is shown with Go back, Open anyway and Report. The relay address is set on the home screen |
| iOS | **Share, then "Check with Sentinel"** (share extension): the link is checked on the phone with the reasons and the real store. Reporting from iOS needs a shared app container (Apple developer account) and is not wired yet |
| Safari (iOS and macOS) | The same extension, with the Shop Check content script; the Safari handler scores store pages and links on the phone |

Phones check the address, not the page (the page is in the other app's browser): brand lookalikes, the lookalike watch, reported stores, throwaway addresses and the domain's age.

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
| On the lookalike watch list (below) | decisive |
| Domain registered in the last 90 days (public registration data, looked up through the relay) | 3 |
| A brand's name only at the start or end of a longer word (`bestbuydress`), not one of its sites | 3 |

Brand matching was checked against 70,000 real newly registered domains (one day of the public feed). The first rule flagged 22, most of them wrong (`apply` for Apple, `cross` for Crocs, `minikegerators` for Nike) and one crashed the check on a non-Latin name. After the fixes (no typo matching for short or common names, a common word counts only next to a shop word, ASCII only), 2 of 70,000 were flagged, both plausible lookalikes (`raybanwayfarer.online`, `skechersnagradnaigra.rs`).

A store page scoring 5 or more is stopped; 3 or 4 gets a caution. The brand list is a starter list of 32 commonly copied brands and their main sites (`crates/sentinel-core/src/shop.rs`); it is to become a signed list distributed like the institution registry, which brands could join.

## Reporting (threshold intel, step S10)

The Report button sends the relay one signed report: a keyed fingerprint of the site (no path, no page) and a signature by a key the device uses only for reports. Devices download the published list and flag every page of a listed store. No report says who sent it and the relay keeps no accounts.

A store is published only when it has been reported by at least 3 (configurable) reporter keys that are **registered, a day old, and on 3 different networks**:

| Defence | What it stops |
|---|---|
| Registration costs a proof of work (about a second per key at the default difficulty) | Creating thousands of keys cheaply |
| A key's reports count only once the key is a day old (reports filed earlier are kept and count later) | A burst of new keys flagging a store, for example a competitor |
| Reports from one network (IPv4 /24, IPv6 /48) count once per store; networks are kept as keyed hashes, not addresses | One person on one connection with many keys |
| 20 reports per key per week; reports stop counting after 8 weeks | Flooding, and stores that have closed |

What it does not stop: an attacker with many networks and days of patience. Device attestation (Play Integrity on Android, App Attest on iOS) is the production answer and needs the publisher's Google and Apple developer accounts. The relay operator holds the fingerprint key and could test guesses, and sees the IP address of each report until the oblivious relay is in place.

## Domain age

`GET /v1/domain-age/{domain}` on the relay returns the registration date from public registration data (RDAP), cached for a week. Only the registrable domain is sent (no path). The desktop app asks for store pages; the phones ask for shared links.

## Lookalike watch

`sentinel-watch` reads the public daily list of newly registered domains (whoisds.com, a sample of each day's registrations) and optionally certificate transparency (crt.sh), runs every address through the lookalike rule and keeps strong matches for 90 days. The relay loads the file (`--watch-file`) and devices flag listed sites even from a plain link. A real run over three days (210,000 new domains) listed 8, including `niketxrun.shop`, `michaelkorshandbagsoutlet.co.uk`, `raybanwayfarer.online` and `wai-mart.com`. crt.sh returned errors (it is a free, often overloaded service); production should read the certificate logs directly. The list is also what to send to the brands' takedown teams, and should be reviewed by a person before it is published, because a listed site is stopped outright.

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
- `cargo test -p sentinel-relay-svc`: unregistered keys refused; three keys on one network never publish; new keys count only after a day; three mature keys on three networks publish; forged and flooding reports refused; domain age; the published and watch lists turn a store into a warning on the device.
- Android (emulator in CI): a lookalike store is stopped on the device, and Sentinel is offered to open web links. iOS (simulator in CI): Shop Check for Safari and the share sheet.
- `node browser-extension/e2e/run.mjs`: a real Chromium with the extension and the app: a YETI lookalike is stopped before loading and the warning links to yeti.com; a no-brand scam store is stopped after its page is read; a genuine store loads untouched; a weaker store gets the banner.
- `sentinel-desktop --shop-check <relay>`: report, publish, and every page of the store is then flagged.

## Not built yet

- Device attestation for reports (needs Google and Apple developer accounts), and the oblivious relay.
- Reporting from iOS (needs an app group, which needs the Apple developer account).
- Reading certificate transparency logs directly instead of crt.sh; human review step for the watch list.
- Signed brand list that brands can join.
