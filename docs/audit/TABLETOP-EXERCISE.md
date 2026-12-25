# Tabletop exercise

A discussion exercise for the people who would respond to a Sentinel incident during the pilot: K6 Labs' incident lead and engineers, and the pilot institution's security, fraud and contact-centre leads. It walks through scenarios against the draft incident response plan (docs/pilot-package/k6-policy-drafts/INCIDENT-RESPONSE.md) and the runbooks it points to. About 90 minutes. Run it once before members join (docs/pilot-package/PILOT-RUNBOOK.md, step 8) and again after any change to the plan.

The technical steps behind scenarios 1 and 2 have been rehearsed on real binaries with test data: `python scripts/ops/drills.py incident` and `python scripts/ops/drills.py backup-restore` (results: docs/audit/INTERNAL-PENTEST.md, section "Operations drills"). The tabletop tests the people and decisions around them, which no script can.

## How to run it

1. The facilitator reads each scenario's start, then each inject in turn, pausing for the group to answer the questions.
2. A note-taker records decisions, who made them, the time each would take, and every point where the plan was unclear or silent.
3. Afterwards, every gap becomes a change to the plan or a row in docs/FINDINGS.md.

## Scenario 1: an institution signing key is stolen

**Start.** Tuesday 10:00. The institution's security team finds that a backup of its beacon service's key file was copied to an unknown host three days ago.

| Inject | Questions |
|---|---|
| The key can sign beacons and Sender Passes for the institution | What can an attacker do with it on members' phones? (docs/BREACH-CONTAINMENT.md section 2) Who decides to revoke it, and how fast? |
| K6 Labs is asked for a registry release revoking the key | Who in K6 Labs can sign a release? Where is the root key? How long until devices see it? (drill: the revoking release is served within seconds of signing; phones pick it up on their next sync, and the emergency stop notice reaches Android and desktop within about a minute) |
| The institution needs to keep confirming real calls | How is a new key made (in the HSM) and listed in a release? What do members see in between? |
| A member calls: "my app says it cannot confirm the bank's call" | What does the contact-centre agent say? |
| The institution's regulator asks what happened | Who writes the timeline? What evidence exists (audit log, security events, registry releases)? |

## Scenario 2: the Sentinel service host is lost

**Start.** Saturday 02:00. Monitoring reports the service and its health checks down; the hosting provider confirms the virtual machine and its disk are gone.

| Inject | Questions |
|---|---|
| Members' phones keep working offline on their cached registry | What stops working? (beacon downloads, intel, guardian alerts in transit) For how long is that acceptable? (CONTINUITY.md targets: [K6 decision]) |
| The backups are in another region | Who restores? From which runbook? (drill: restore and start took seconds on a PC; a real host adds provisioning time) |
| The gateway seed backup turns out to be a day old | What happens to apps? (they fetch the new key on their next request after a 400; docs/OPERATIONS.md, Backups) |
| Guardian alerts queued before the loss are gone (they are held in memory) | Who tells families, if anyone? Is that acceptable for the pilot? (docs/OPERATIONS.md: GAP) |

## Scenario 3: a member is shown CONFIRMED for a scam call

**Start.** A member tells the contact centre the app showed CONFIRMED during a call that turned out to be a scam, and money moved.

| Inject | Questions |
|---|---|
| Severity? | Who decides? (INCIDENT-RESPONSE.md section 2) Is the kill switch pulled at once, before anyone knows the cause? Who has the emergency key? |
| Possible causes | The institution's dialer really called the member at that minute (a real call and a scam call overlapped); a chance false confirmation of the beacon filter (docs/FINDINGS.md F-4 gives the rate by contact volume); a stolen enrollment secret; a defect. How is each ruled in or out without any content from the member's phone? |
| The member offers screenshots | What may K6 Labs receive, and where may it be kept? |
| A journalist asks | Who speaks? What is said? |

## Scenario 4: a vulnerability report arrives

**Start.** An email to the SECURITY.md address says the native-messaging host on the desktop accepts messages from any browser extension.

| Inject | Questions |
|---|---|
| Triage | Who reads it, and within what time? How is it reproduced safely? |
| It is real and affects all desktop users | How is a fixed build shipped (desktop releases are not yet signed: GAP)? Who tells the pilot institution? |
| The reporter asks for credit and a bounty | What does the policy say? |

## Scenario 5: the oblivious relay operator is breached

**Start.** The separate company running the oblivious relay reports that its logs (which should not exist) were kept for a month by a misconfigured load balancer.

| Inject | Questions |
|---|---|
| What was exposed? | Device IP addresses and timing, but only ciphertext (docs/OBLIVIOUS-RELAY.md). Does that become personal data in combination with anything K6 Labs holds? |
| The relay secret may also be exposed | Steps: new `relay.secret` for both operators (docs/OPERATIONS.md, Incident steps). Who coordinates? |
| Notification | Which institutions, regulators or members must be told? (counsel, VERIFY) |

## After the exercise

| Output | Owner |
|---|---|
| Notes with decisions and timings | Note-taker |
| Changes to the incident response plan | K6 Labs incident lead |
| New findings in docs/FINDINGS.md | K6 Labs engineering |
| Date of the next exercise | K6 Labs incident lead |
