"""Select the real reported scam texts that impersonate an institution in the US starter
registry, from the IMC 2025 smishing dataset (Agarwal, Papasavva, Suarez-Tangil and Vasek,
"Fishing for Smishing", ACM IMC 2025, doi:10.1145/3730567.3764431; data CC BY 4.0,
github.com/reportsmishing/Smishing-Dataset-IMC25, dataset/final_dataset_output.csv).

The institution comes from the researchers' own named_entity column, not from a search of
the text, so the selection is theirs. English texts only; exact repeats (after folding case
and spacing) counted once per institution. Writes institution<TAB>text for
crates/sentinel-core/examples/real_impersonation.rs. The data is not committed.

  python scripts/model/prepare_imc25.py final_dataset_output.csv out.tsv
"""
import collections
import csv
import re
import sys

# named_entity value (lower case) -> registry id. First match wins. Look-alike labels that are
# other organisations ("australia postal service", "gcash app", "small cash app") must not match.
ENTITY = [
    (r"\birs\b|internal revenue", "irs"),
    (r"\busps\b|^(united states |us )?postal service$", "usps"),
    (r"\bchase\b", "chase"),
    (r"wells ?fargo", "wells-fargo"),
    (r"capital ?one", "capital-one"),
    (r"\bdiscover\b", "discover"),
    (r"navy federal", "navy-federal"),
    (r"(^|,)cash ?app( inc| company)?($|,)", "cash-app"),
]


def norm(t):
    return re.sub(r"[^a-z0-9<>]+", " ", t.lower()).strip()


src, out = sys.argv[1:3]
seen = set()
kept = collections.Counter()
repeats = collections.Counter()
entities = collections.defaultdict(collections.Counter)
with open(out, "w", encoding="utf-8", newline="\n") as f:
    for r in csv.DictReader(open(src, encoding="utf-8")):
        if r["language"] != "English":
            continue
        e = r["named_entity"].strip().lower()
        inst = next((i for p, i in ENTITY if re.search(p, e)), None)
        if not inst:
            continue
        text = " ".join(r["text"].split())
        key = (inst, norm(text))
        if not text or key in seen:
            repeats[inst] += 1
            continue
        seen.add(key)
        kept[inst] += 1
        entities[inst][e] += 1
        # third column: how it was sent, as the dataset records it (the number or address
        # itself is redacted): "phone number", "email", "alphanumeric" or empty
        sender = " ".join(r.get("sender_id", "").split()).lower()
        f.write(f"{inst}\t{text}\t{sender}\n")
print("kept", dict(kept), "total", sum(kept.values()))
print("exact repeats dropped", dict(repeats))
print("entity values per institution", {k: dict(v) for k, v in entities.items()})
