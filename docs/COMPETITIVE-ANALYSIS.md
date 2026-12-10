# Competitive analysis

Sources: each competitor's own website, read on 2026-12-10 (home, plans and feature pages), and their US patents and published applications on Google Patents, found by assignee. Marketing claims are theirs and are not verified here. This is not legal advice; the patent section is an engineering screen for a patent attorney's freedom-to-operate review.

## What each one sells

| | Hiya | LifeLock (Gen Digital) | Aura | RoboKiller | Truecaller |
|---|---|---|---|---|---|
| Core idea | Number reputation from network-scale call data ("28B+ calls analyzed monthly"), in carriers and phone makers | Identity theft monitoring, restoration and insurance | All-in-one identity, credit, device and family protection | Spam call and text blocking, audio fingerprinting, "Answer Bots" | Crowd-sourced caller ID ("500M+ people") |
| Calls | Spam blocking, branded calling for businesses, real-time AI voice detection, "stays on after the pickup" | none listed on the home page | Spam call blocking and screening (add-on) | Predictive analytics and audio fingerprinting | Caller ID, auto-block, AI Call Scanner, Assistant screening, call recording |
| Texts and email | Spam texts (app) | "Ask us before you interact" (manual) | Email protection (add-on) | Spam texts | SMS fraud flags, Message ID, URL checker, Scam Checker |
| Links and stores | none | none | VPN blocks known scam and phishing sites | none | URL checker |
| Identity and money | none | 3-bureau credit monitoring, payday loan lock, home title, 401(k) alerts, data broker removal, dark web scan, up to $3M coverage, up to $10K scam reimbursement, US restoration specialists | 3-bureau monitoring with Experian lock, transaction alerts, data broker removal, $1M to $5M insurance, $50K cybercrime cover, antivirus, VPN, password manager | none | none |
| Family | none | family plans | parental controls, gaming cyberbullying alerts (Kidas), Digital Wellbeing Score | none | none |
| Price seen | business plans; app | $12.49, $19.99, $34.99 a month | $12 (one adult) to $32 (family) a month | subscription | free with ads, Premium |

## Where all five are weak, and Sentinel is not

1. **None of them can prove a bank really contacted you.** Every one scores the number (reputation, crowd reports, call patterns, audio). A scammer spoofing the bank's real number, or a fresh number with no history, passes that check. Sentinel's contact beacon and Sender Pass are cryptographic proof from the institution itself: CONFIRMED or NOT CONFIRMED (docs/VERIFY-CALLER.md). Hiya's "branded calling" shows a name; it does not prove the caller.
2. **They judge each call or text alone.** Sentinel links the 2:02 text, the 2:09 call and the 2:14 link into one scam chain and stops the *action* (opening the link, paying), with the bank's real number.
3. **They see your data.** Truecaller is built on uploaded contact books; Hiya checks every call against its servers; Aura and LifeLock hold SSNs and bank logins. Sentinel checks on the phone, erases the content with a signed receipt, and talks to its service through an oblivious relay so the service never sees who asked.
4. **No one protects an older parent without reading their messages.** Aura's family features are for children. Sentinel's Family Guardian alerts carry no text field at all.
5. **Scam stores from social ads.** Only Aura (VPN block lists) and Truecaller (URL checker) touch links, and both are list based. Sentinel's Shop Check catches brand lookalikes, brand-new domains and crowd reports at the click, on phone and browser.
6. **Real bank numbers.** LifeLock and Aura tell you to "call the number on your card". Sentinel shows the institution's real number from a signed registry, at the moment it matters.

## Where they are ahead today

| Gap | Who has it | How Sentinel can close it |
|---|---|---|
| Scale of call data and carrier distribution | Hiya (carriers, Samsung), Truecaller (500M users) | Do not copy. Sell the opposite: institutions pay to be *provable* (the institution toolkit), carriers and banks bundle Sentinel. Proof does not need a billion-call database |
| Real-time AI voice and deepfake detection | Hiya, Truecaller AI Call Scanner | Proof of origin beats a cloned voice: if the bank's beacon says NOT CONFIRMED, the voice does not matter. Add a family "safe word" check and post-call review rather than in-call content analysis (see patents) |
| Insurance, scam reimbursement, restoration specialists | LifeLock ($10K scam, $3M ID theft), Aura ($50K cyber, $1M to $5M) | Partner with an insurer. Sentinel's signed erasure receipts and proven-contact records are evidence an insurer can price lower. A "verified contact guarantee" (if Sentinel said CONFIRMED and it was a scam, we pay) is something none of them can offer |
| Credit monitoring, data broker removal, dark web scans | LifeLock, Aura | Partner (bureau APIs, a removal service) rather than build. Use breach data as a signal for the scam engine (below), which they do not |
| Call recording, Assistant answering calls | Truecaller, RoboKiller Answer Bots | Low priority; legal exposure (two-party consent states) and patents |
| Brand awareness, store rankings | all | Not a feature problem. Needs reviews, distribution through banks and credit unions, and a free tier |

## An engine that keeps learning (proposed)

What the user asked for: when a new breach or scam wave appears, Sentinel is already building the protection. The safe way to do that is automatic detection and automatic *candidates*, with measured gates before anything reaches customers:

1. **Watch**: newly registered domains and certificate logs (built for Shop Check), public breach notices (state attorney general lists, the institution's own notices), FTC and IC3 scam alerts, user reports through the threshold relay.
2. **React automatically within minutes**:
   - A breach at an institution: raise Sentinel's sensitivity for impersonation of *that* institution for 30 to 90 days (texts naming it from unproven senders are blocked rather than warned). This is a signed, expiring registry flag, so it can ship without retraining anything.
   - New lookalike domains of a protected brand: onto the watch list.
3. **Build candidates automatically**: new scam wording becomes new training examples; the model is retrained; new rules are proposed.
4. **Gate before release**: every candidate must pass the held-out scam sets and a false-alarm set of real institution messages (finding F-7 showed how a plausible rule can block every real Chase text). Passing candidates ship as a signed update; failing ones go to a person.
5. **Never** let an unreviewed rule block a proven sender.

## Patents screened

Patent infringement is decided claim by claim: a product infringes if it does everything in one claim (or an equivalent of each step). There is no "15% different" test, and small changes do not avoid a claim if every element is still there. The reliable design rule is to **leave out at least one required element of each relevant claim**, and to have a patent attorney confirm it before launch.

| Patent (owner, status from Google Patents) | What claim 1 requires | Sentinel today | Rule to keep |
|---|---|---|---|
| US10122851B2 Out-of-band call verification (Hiya, active, to 2037) | The caller registers a *scheduled future* call; the server identifies the called device and sends it the verification messages for that device | The institution records contacts as they happen into one public beacon of keyed fingerprints; every device downloads the same beacon (through the oblivious relay) and checks locally; the server never identifies the device | Never add a per-device verification endpoint or pre-registration of future calls |
| US10455085B1 Real-time scam protection on phones (Symantec, now Gen Digital, active, to 2038) | During a voice call, text of the call contents is analyzed for a payment or transfer request and the user is advised during the call | Not built. The planned VoIP voice step (milestone 5) would come close | Do not analyze call content during the call. Judge calls by proof of origin and the chain, and intervene when the user acts (pays, opens a link) |
| US20260222486A1 Real-time fraud and AI voice detection (Hiya, pending) | In-progress call, a filtering model then a fraud model on number and audio, alert on the called device | Not built | Same as above; recheck when it grants |
| US10080112B2 Unwanted caller identification for restricted devices (Hiya, active, to 2034) | User preference sent to a server, a *personalized* database of *unwanted* callers stored as a separate address book read by the default caller ID | iOS Call Directory labels registry numbers of real institutions from one signed registry, the same for everyone | Keep the registry the same for all users and about real institutions, not a personalized spam list |
| US9762731B1 Denying robocalls by recorded audio (TelTech, RoboKiller's maker, active, to 2032) | A switch answers, records audio and compares it to recorded unwanted calls | Nothing like it | Do not fingerprint call audio |
| US8893286B1 Typo-squatting (Symantec, active, to 2032) | Collect the user's prior websites, detect a sensitive-data field, compare the URL to trusted URLs by a threshold | Shop Check compares a store's address to brand names, but collects no browsing history | Never use browsing history in Shop Check |
| US8949981B1 Unsafe links on a social network (Symantec, active, to 2032) | Pull the user's profile data from the social network and scan its links periodically | Checks only the link the user opens | Do not scan users' social feeds |
| US20250106266A1 Spam categorization (Truecaller, pending) | Server combines user feedback with calling and messaging behaviour of a number | Threshold reports are for stores, as keyed fingerprints | If reports are extended to phone numbers, keep them as threshold-published fingerprints without behaviour analysis, and recheck the claims if it grants |
| US10135973B2 CNAM injection (Hiya, active, to 2037) | Carrier CNAM query, delay the call, return reputation | Not applicable (no carrier integration) | Recheck before any carrier deal |
| US10778839B1 Phishing calls through verified attributes (NortonLifeLock, active) | Not read: Google Patents returned errors | | Read before building anything with call attributes |

Gen Digital (LifeLock, Norton) holds over 2,600 US patents and Aura's portfolio comes largely from Intersections (identity theft monitoring). A full search by subject, not only by owner, is part of the attorney's review.

## Order of work recommended

1. Breach-aware protection and the gated update pipeline (the learning engine above): no competitor connects breach data to message checking.
2. The "verified contact guarantee" with an insurer: turns Sentinel's proof into a promise the others cannot match.
3. Bank and credit union distribution: the institution toolkit with a pilot (needed for milestone sign-off anyway).
4. Family safe word and post-call review for voice scams, designed around the patents above.
5. Partnerships for credit monitoring and data broker removal, to match the identity suites on the checklist.
