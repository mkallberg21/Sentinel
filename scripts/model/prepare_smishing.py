"""Convert the SMS Phishing Dataset (Mishra and Soni, 2022, Mendeley Data,
doi:10.17632/f45bkkt8pr.1, CC BY 4.0) to the label<TAB>text form that
crates/sentinel-core/examples/real_sms.rs reads, dropping every text that also appears in the
SMS Spam Collection. The on-device model trains on half of that collection, so an
overlapping text would make the measurement look better than it is.

  python scripts/model/prepare_smishing.py Dataset_5971.csv SMSSpamCollection out.tsv
"""
import csv
import re
import sys


def norm(t):
    return re.sub(r"[^a-z0-9]+", " ", t.lower()).strip()


src, uci, out = sys.argv[1:4]
seen = set()
for line in open(uci, encoding="utf-8", errors="replace"):
    _, _, body = line.rstrip("\n").partition("\t")
    seen.add(norm(body))
kept = {"ham": 0, "spam": 0, "smishing": 0}
dropped = {"ham": 0, "spam": 0, "smishing": 0}
own = set()
with open(out, "w", encoding="utf-8", newline="\n") as f:
    for r in csv.DictReader(open(src, encoding="utf-8", errors="replace")):
        label = r["LABEL"].strip().lower()
        text = " ".join(r["TEXT"].split())
        n = norm(text)
        if not n:
            continue
        if n in seen or n in own:
            dropped[label] += 1
            continue
        own.add(n)
        kept[label] += 1
        f.write(f"{label}\t{text}\n")
print("kept", kept, "dropped as in the SMS Spam Collection or repeated", dropped)
