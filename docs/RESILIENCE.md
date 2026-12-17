# Resilience: what still works when a service is down

For vendor-risk reviews. Sentinel's checks run on the member's device. This page lists every outside party the apps depend on, what the member sees when it is unreachable, and the test that shows it. Rule: when something cannot be checked, Sentinel warns more, never less, and never shows "verified" or CONFIRMED on the strength of something it could not check.

## What the apps talk to

The apps make network requests only to the Sentinel relay service, and only through it, optionally via the oblivious relay. They have no runtime dependency on any enterprise security product (Zscaler, CrowdStrike or others): no SDK, library, agent or service of theirs is in the apps or the services (checked by searching the Rust, Gradle and Swift sources and dependency files for these vendors' names). The relay service itself calls Have I Been Pwned (breach check), public registration data (RDAP, domain age) and Stripe (desktop subscriptions); the apps never call them directly.

## Outages

| Unreachable | What keeps working | What the member sees | Shown by |
|---|---|---|---|
| Everything: no network at all | Every on-device check: claim versus proof for calls, texts, email, chat and links; sender and link contradictions; the scam chain and the payment and link pause; the on-device model; device safety (remote-access and screen-sharing checks); safe code; panic help with the registry's verified numbers; voice check on desktop | Same warnings as online. Proof that comes with the message itself (DKIM and DMARC from the mail provider, a Sender Pass, the carrier's STIR result) is still checked | `tests/offline.rs` `with_no_service_at_all_on_device_protection_is_unchanged` |
| The institution's beacon (its service, or the path to it) | Everything above | Verify caller and calls at ring time answer CANNOT CONFIRM ("Sentinel could not get their latest call record") with the institution's verified number; never CONFIRMED | Same test; worked example V-checks |
| The Sentinel service for longer than the registry's life (90 days per release) | Everything above, on the last verified registry | Genuine institution contacts are warned about instead of shown as verified, because a key or number may have been revoked in a release the phone could not fetch; beacons answer CANNOT CONFIRM. Scams are stopped exactly as before. The apps say so on screen: "Sentinel's list of institutions is out of date. Scam checks still run, but no call, text or email can be shown as verified until a newer list downloads." (desktop Protection card, top of the Android and iPhone home screens; same words on all three, read from `registry_expired`; tests `an_out_of_date_registry_is_shown_and_a_current_one_is_not` on the desktop, `anOutOfDateRegistryIsShownAndACurrentOneIsNot` on Android, `testOutOfDateRegistryIsShownAndACurrentOneIsNot` in Swift) | `tests/offline.rs` `an_expired_registry_still_protects_and_never_vouches`, with the control `the_same_items_on_a_current_registry_are_verified`; worked example R1; finding F-18. The same holds on a federated registry (bundle with quorum and log checkpoint): `tests/federated.rs` `an_expired_bundle_still_starts_offline_and_proves_nothing` |
| The oblivious relay | Every on-device check | Requests that would go through it (beacons, registry, lists) fail, so the rows above apply: CANNOT CONFIRM, and the registry ages | `docs/OBLIVIOUS-RELAY.md` |
| Have I Been Pwned, RDAP, Stripe (through the relay service) | Everything except the lookup itself | Breach check cannot run; a store's domain age is unknown, so that one warning signal is missing (unknown is never treated as safe); a desktop subscription keeps working on its signed token until its period ends plus 3 days' grace | `shop.rs` (age used only when known), docs/BILLING.md |
| Threat advisories and reported-store or reported-number lists | Everything except those extra warnings | They only ever add warnings; without them the base checks are unchanged | docs/ADVISORIES.md, docs/SHOP-CHECK.md |
| An institution's enterprise security vendor (for example its secure web gateway or endpoint agent) | Everything on the member's device | If the outage cuts the institution's own beacon service off the internet, its calls show CANNOT CONFIRM until it is back. Members' phones are not affected otherwise | Beacon row above |

## What is never relaxed offline

- A registry with a bad signature, from another root, older than one the device accepted, or not yet valid is refused, at start-up and at every update (`only_expiry_is_tolerated_at_start_up`).
- An emergency stop notice received earlier stays in force; revoked keys stay revoked after a restart (docs/BREACH-CONTAINMENT.md).
- A newer release that has itself already expired is not accepted as an update (`a_newer_registry_ends_fail_safe_mode_and_an_expired_one_does_not_replace_it`); a current one ends fail-safe mode at once.

## Not built yet

| Item | What closes it |
|---|---|
| The iPhone notice verified | Written and unit tested in Swift, but iOS builds only in CI, which is paused until 1 January 2027 |
| Running these tests in CI on every platform | GitHub Actions is paused until 1 January 2027; they run in the local gate now |
| A network-blocked run of the real apps (not just the engine) | An emulator run with networking off, and a desktop run with the relay address pointing at a closed port |
| Fetching a newer registry from more than one place | Mirrors and institution-hosted copies; releases verify themselves, so any copy is safe to use (docs/spec/verified-contact.md section 15) |
