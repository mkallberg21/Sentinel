# On-device scam model

A logistic regression over hashed words and word pairs (32,768 weights, 128 KB), trained offline and shipped inside the app. It reads only the text of the item being inspected, runs inside the erasure gate with the rest of the inspection, and sends nothing anywhere. It can raise a delivered item to a warning; it never blocks on its own and never overrides a proven sender.

| File | Role |
|---|---|
| `scripts/model/features.py` | Reference tokenizer and feature hashing |
| `scripts/model/gen_corpus.py` | Synthetic training corpus: 17 scam families, 11 legitimate families, varied writing styles (fixed seed) |
| `scripts/model/train.py` | Training, family-held-out cross-validation, threshold, export |
| `crates/sentinel-core/model/` | Weights and parameters (generated) |
| `crates/sentinel-core/src/model.rs` | Inference; a test checks tokens, features and scores match the Python code exactly |

## Results (all synthetic; label: modeled, not field data)

| Measure | Word list only | With the model |
|---|---|---|
| Cross-validation, whole message families held out (6,340 rows) | | 66% caught, 2.4% false alarms |
| Held-out set 1 (24 cases, written before tuning) | 46% caught, 9% false alarms | 92% caught (12 of 13), 9% false alarms (1 of 11) |
| Held-out set 2 (40 cases, written before the training corpus, commit 91fcd15) | 45% caught, 5% false alarms | 90% caught (18 of 20), 10% false alarms (2 of 20) |

Held-out misses: a romance opener and a crypto investment pitch (set 2), and a call with no text (set 1). False alarms on set 2: a car service reminder with a phone number (model), and a payment receipt naming Lakeside Pay from an unregistered long number (claim rule: an unproven claim gets a caution, as designed).

Limits, stated plainly:
- The same person wrote the training templates and the held-out sets, so these sets are easier than real traffic. The family-held-out cross-validation (66%) is the more cautious figure.
- Real accuracy needs real labelled messages from a pilot, with consent, measured the same way. That is a milestone 6 item.
- The model has to be retrained when new scam families appear; the weights can be shipped with the signed registry update.
