# On-device scam model

A logistic regression over hashed words and word pairs (32,768 weights, 128 KB), trained offline and shipped inside the app. It reads only the text of the item being inspected, runs inside the erasure gate with the rest of the inspection, and sends nothing anywhere. It can raise a delivered item to a warning; it never blocks on its own and never overrides a proven sender.

| File | Role |
|---|---|
| `scripts/model/features.py` | Reference tokenizer and feature hashing |
| `scripts/model/gen_corpus.py` | Synthetic training corpus: 17 scam families, 11 legitimate families, varied writing styles (fixed seed) |
| `scripts/fetch-sms-collection.sh` | Fetches the SMS Spam Collection (real texts; not committed) |
| `scripts/model/train.py` | Training, family-held-out cross-validation, threshold, export |
| `crates/sentinel-core/model/` | Weights and parameters (generated) |
| `crates/sentinel-core/src/model.rs` | Inference; a test checks tokens, features and scores match the Python code exactly |
| `crates/sentinel-core/examples/real_sms.rs` | Real texts through the whole engine with the real US starter registry |

## Training data

- The synthetic corpus (6,287 rows) and the tuning scam library.
- **Real texts:** the SMS Spam Collection v.1 (Almeida and Gomez Hidalgo, 2011; UCI Machine Learning Repository, CC BY 4.0), 4,827 genuine and 747 spam texts from real phones, mostly UK and Singapore. It is split in two halves by a hash of the text, so a repeated text is always in one half. The model trains on one half (2,476 genuine, 365 spam); the other half is never read in training and is used only to measure.

## Results

Real texts, the half not used in training (**real** data; `docs/real-sms-report.json`; whole engine, Balanced mode, real US starter registry, each text from an unknown number):

| Measure | Model trained on synthetic text only | Model trained with real texts |
|---|---|---|
| Genuine texts warned about or held | 10.2% (all 4,827) | **0.3%** (8 of 2,351) |
| Genuine texts held | 0% | **0%** |
| Spam flagged | 57% (all 747) | **87%** (332 of 382) |

The spam in this collection is mostly prize, premium-rate and marketing spam, not impersonation, so its rate is context rather than a target. The 8 genuine texts warned about include two copies of a bank's payee alert ("Log in at icicibank.com and enter URN to confirm"), which reads like a scam, and two copies of a job-advert text.

Real phishing texts the model never saw (**real** data; `docs/real-smishing-report.json`): the SMS Phishing Dataset (Mishra and Soni, 2022, Mendeley Data, doi:10.17632/f45bkkt8pr.1, CC BY 4.0), keeping only texts that are not in the SMS Spam Collection (`scripts/model/prepare_smishing.py`), so nothing here was trained on:

| Measure | Result |
|---|---|
| Phishing ("smishing") texts flagged | **88%** (243 of 276): 242 warnings, 1 held |
| Genuine texts warned about or held | 0.6% (3 of 463), none held |
| Spam flagged | 76% (108 of 143) |

Only one phishing text is held: a Bank of America "re-activate" text, missed before Bank of America joined the starter registry and held since (measured again on 13 December 2026; adding TD Bank and Charles Schwab changed no other result). Almost no other text claims an institution in the US starter registry; most are UK and Indian prize, tax-refund, payment-app and bank texts. Missed examples include Paytm KYC expiry texts, and COVID grant texts. These misses were not used for tuning; fixing them would need a fresh unseen set to measure again.

### Real texts impersonating the institutions in the US starter registry

**Real** data (`docs/real-impersonation-report.json`): the IMC 2025 smishing dataset (Agarwal, Papasavva, Suarez-Tangil and Vasek, "Fishing for Smishing", ACM IMC 2025, doi:10.1145/3730567.3764431, CC BY 4.0), built from texts people reported. `scripts/model/prepare_imc25.py` keeps the English texts that the researchers themselves labelled as impersonating the IRS, USPS, Chase, Wells Fargo, Navy Federal, Capital One or Cash App (Discover had none), each distinct text once: **390 texts**. Measured with `examples/real_impersonation.rs`, as a phone sees them from an unknown US number. The model never trained on them.

A hash of each text puts it in a development half (201) or a held-out half (189). The development half showed three spellings the claim check missed: a one-word name in capitals ("CHASE:"), a name run together ("WellsFargo", "NavyFederal^gb9f") and an acronym with dots ("I.R.S", "U.S.P.S"). The rule was widened for those three only, with tests and friend-text controls in `tests/us_starter.rs`. The held-out half was not looked into; its figures are the estimate.

The researchers replaced links and numbers with placeholders such as `<URL>`. "As published" keeps them, so link and number signals are lost (a lower bound). "Links restored" swaps in a neutral link that is not the institution's and an unregistered number (**modeled**: the link and number are ours, not the scammer's).

| Held-out half (189 texts) | Before the change | After |
|---|---|---|
| Recognised as a claim to be that institution, as published | 61.4% | **68.8%** |
| Flagged (warned or held), as published | 83.1% | **84.7%** |
| Held, as published | 4.2% | 4.2% |
| Recognised, links restored (modeled) | 73.0% | 82.0% |
| Flagged, links restored (modeled) | 93.1% | 93.7% |
| Held, links restored (modeled) | 52.9% | 59.3% |

Genuine texts were not affected: 0.3% warned and none held on the SMS Spam Collection test half, 0.6% warned and none held on the SMS Phishing Dataset, both unchanged; the worked example passes 62 of 62 and the synthetic held-out rates did not move.

Why few are held as published: holding needs something to act on (a link off the institution's domain, a number that is not its number), and the placeholders removed exactly that. Known gaps from the development half, left as they are: "ChaseBanking" and other names glued to another word, "[Postal Service]" without "U.S.", and the dataset's own noise (two genuine "The IRS will never text you" warnings are labelled as scams). Not measured: genuine texts from these institutions (none with a usable licence was found), so this set gives the catch rate, not the false-alarm rate on real bank alerts.

#### Sender types, and the USPS short code (14 December 2026)

The figures above give every text an ordinary US number as its sender. The dataset records how each text was sent (the number or address itself is redacted): for the 163 distinct texts naming USPS, 48% came from a phone number, 30% from an email address (iMessage), 21% have no recorded type and 1% from a sender name. `prepare_imc25.py` now keeps that type, and `real_impersonation` takes a fifth argument: `number` (the earlier figures, still the default), `dataset` (the recorded type; unrecorded as a US number) or `dataset-low` (unrecorded as a sender name, which no sender-number rule can contradict: a lower bound). An email address claiming a bank already contradicts it (its domain is not the bank's), so the recorded types raise the held rate for every institution, not only USPS.

USPS joined the registry's short codes with 28777: usps.com publishes it for its texts, and the Postal Inspection Service says "USPS utilizes the 5-digit short codes to send and receive SMS" (uspis.gov). A text from 28777 is then proof of origin, and a USPS claim from any other sender is a contradiction. Wells Fargo was not added: its page only says alert sign-up comes from 93557, not that all its texts do, so listing it could contradict genuine Wells Fargo texts from other numbers. An engine change that would let a listed short code say nothing about long numbers was measured (three synthetic scams fell from held to warned, real results unchanged) and not adopted.

Held-out half (189 texts), the registry before and after the USPS short code; the same build:

| Senders | Reading | Flagged | Held, all | USPS texts held (of 55) |
|---|---|---|---|---|
| A US number for every text | as published | 84.7% (unchanged) | 4.2% to 28.0% | 3 to 48 |
| Recorded types | as published | 84.7% (unchanged) | 25.9% to 39.2% | 23 to 48 |
| Recorded types, lower bound | as published | 84.7% (unchanged) | 25.9% to 36.5% | 23 to 43 |
| Recorded types | links restored (modeled) | 93.7% (unchanged) | 69.8% to 75.1% | 39 to 49 |
| Recorded types, lower bound | links restored (modeled) | 93.7% (unchanged) | 69.8% to 73.5% | 39 to 46 |

Genuine texts: the SMS Spam Collection test half is unchanged (8 of 2,351 warned, none held); it holds no USPS texts. A genuine USPS tracking text from 28777 is delivered as verified (synthetic, `tests/us_starter.rs`). Not measured: genuine USPS texts in the field. Because the held-out half was measured several times in this comparison, the next registry change should be judged on a fresh set.

Synthetic sets (**modeled**, not field data):

| Measure | Word list only | Synthetic-only model | With real texts |
|---|---|---|---|
| Cross-validation, whole message families held out | | 66% caught, 2.4% false alarms (6,340 rows) | 64% caught, 2.0% false alarms (9,181 rows) |
| Held-out set 1 (24 cases, written before tuning) | 46% caught, 9% false alarms | 92% caught, 9% false alarms | 92% caught (12 of 13), 0% false alarms (0 of 11); 100% (13 of 13) since F-17, see below |
| Held-out set 2 (40 cases, written before the training corpus, commit 91fcd15) | 45% caught, 5% false alarms | 90% caught, 10% false alarms | 95% caught (19 of 20); 1 of 20 legitimate warned, none held |

The held-out false alarms also fell because of two rule fixes in the same change: words inside an institution's name no longer count as scam stages ("Lakeside Pay" is not the word "pay"), and a contradicted claim with nothing to act on (no link, number, request, pressure or pretext) is warned about rather than held in Balanced mode. Adding one-time-code phrases ("read us the 6 digit code") was prompted by held-out set 2 item scam-19, so set 2 is no longer strictly held out for that phrase family.

Held-out misses: a romance opener (set 2) and a call with no text (set 1). The set 1 call shows the fictional Lakeside Pay's published customer number; since F-17 (calls on an institution's published number are claims, found on the real US registry and not on this set) it is warned as unproven, so set 1 is now 13 of 13 caught, still 0 of 11 false alarms. Set 2 and the library are unchanged (19 of 20; 34 of 34). Measured with `cargo run --release -p sentinel-core --example rates` before and after the change.

Limits, stated plainly:
- The real genuine texts are from 2011 and mostly personal chat. The real phishing texts (276) are mostly UK and Indian and rarely name a US institution, so they measure the scam detector, not the claim check against the US registry. US impersonation texts would measure that.
- The same person wrote the synthetic training templates and held-out sets, so those sets are easier than real traffic; the family-held-out cross-validation (64%) is the more cautious figure.
- Real accuracy on Sentinel's users needs real labelled messages from a pilot, with consent, measured the same way. That is a milestone 6 item.
- The model has to be retrained when new scam families appear; the weights can be shipped with the signed registry update.
