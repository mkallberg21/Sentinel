# Sentinel alongside Zscaler and CrowdStrike

**They protect staff. Sentinel protects members.** Sentinel works alongside an institution's enterprise security vendors and replaces none of them.

Context: CrowdStrike announced on 23 November 2026 that it will acquire Zscaler in a stock deal reported at about $44 billion (Wall Street Journal, New York Times, TechCrunch, Reuters). The expected closing date and analysts' views of the combined company are not checked here (VERIFY before quoting).

## Where each sits

```
            INSTITUTION                                   MEMBERS
 +--------------------------------------+        +------------------------------+
 | Staff laptops and servers            |        | Member's own phone, computer |
 |   endpoint agent (CrowdStrike)       |        |                              |
 | Staff access to apps and the web     |        |   Sentinel app: checks calls,|
 |   zero-trust gateway (Zscaler)       |        |   texts, email, chat, links  |
 |                                      |        |   on the device              |
 | Sentinel beacon service (one app     | -----> |                              |
 | among others, behind those controls) | signed |   no institution software,   |
 |   records the institution's real     | proofs |   no access to institution   |
 |   contacts, signs beacons and passes |        |   systems                    |
 +--------------------------------------+        +------------------------------+
```

| | Enterprise zero-trust and endpoint vendors | Sentinel |
|---|---|---|
| Protects | Staff devices, staff access to applications, the institution's network and data | Members, on their own devices, against people impersonating the institution |
| Runs on | Institution-managed laptops, servers and network paths | Members' phones and computers (an app the member installs), plus one service the institution runs |
| Sees | Staff traffic and activity, as the institution's security policy allows | Nothing at the institution. On the member's device, each item is checked in locked memory and erased; no content leaves the device |
| Answers | "Is this staff member, device and session allowed?" | "Did my credit union really contact me?" |
| Stops | Intrusions, malware and data loss inside the institution | A member being talked into paying, sharing a code or installing remote access by someone posing as the institution |

## What Sentinel does not do

- It is not an endpoint detection and response product, a secure web gateway, a VPN replacement or a network access control: it never runs on staff devices or institution networks.
- It does not monitor staff, institution systems or member accounts, and it does not see transactions.
- It is an app on the member's device; nothing is installed on staff systems.
- It does not decrypt or inspect anyone's traffic in a cloud: member content is checked only on the member's own device.

## Where they meet

- The beacon service is one more application inside the institution. It runs behind the institution's existing controls like any other, and keeps its own: per-system keys limited to their routes, rate limits, an audit log, a kill switch, and a security event feed without member data that a SIEM can read (docs/BREACH-CONTAINMENT.md).
- If an enterprise vendor's outage takes the beacon service off the internet, members' phones answer "cannot confirm" for that institution's calls and keep every other protection (docs/RESILIENCE.md).
- Planned, not built: an optional aggregate export of the beacon service's counts (confirmations, member alerts, safe codes, security events) in formats SIEMs ingest, with no member data.
