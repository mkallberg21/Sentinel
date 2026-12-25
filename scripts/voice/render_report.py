"""Render a voice-model report (eval_v6.py, eval_v7.py or eval_v8.py output) as the VOICE.md results table.

  python scripts/voice/render_report.py docs/voice-model-v7-report.json

Prints the table (each cell: synthetic clips caught / real clips flagged, as in VOICE.md), the
clips flagged on the blind test as counts against the 2% limit, the adoption result per candidate
and, if present, the signed milestone 5 target. Every number comes from the report; nothing is
typed by hand, so the write-up cannot drift from the measured result.
"""
import json
import math
import sys

LABELS = {
    "blind-v6": "Blind: Zonos clones of held-out VoxPopuli and MLS speakers",
    "blind-v7": "Blind: CosyVoice2 clones of held-out VoxPopuli, MLS and LibriSpeech speakers",
    "blind-v8": "Blind: Dia clones of held-out MLS, LibriSpeech and Earnings-22 speakers",
    "asv-eval": "ASVspoof 2019 attacks A07 to A19",
    "edge": "Microsoft Edge voices against real speech",
}


def pct(x):
    return "n/a" if x is None else f"{100 * x:.1f}%"


def wilson(k, n, z=1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def main():
    rep = json.load(open(sys.argv[1], encoding="utf-8"))
    conds = rep["conditions"]
    sets = rep["sets"]
    first = next(iter(sets.values()))
    models = [k for k, v in first.items() if isinstance(v, dict) and isinstance(v.get(conds[0]), dict)]
    out = ["| Test set | Condition | " + " | ".join(models) + " |", "|---|---|" + "---|" * len(models)]
    for st, s in sets.items():
        n = s["synthetic"] + s["real"]
        head = f"{LABELS.get(st, st)} ({s['synthetic']:,} synthetic, {s['real']:,} real)"
        if st.startswith("blind"):
            head = f"**{head}**"
        for i, c in enumerate(conds):
            cells = [f"{pct(s[m][c]['caught'])} / {pct(s[m][c]['false_alarms'])}" for m in models]
            out.append(f"| {head if i == 0 else ''} | {c} | " + " | ".join(cells) + " |")
        if s.get("pairs_left_out_clone_failed"):
            out.append(f"|  | (pairs left out, clone failed: {s['pairs_left_out_clone_failed']}) |" + " |" * len(models))
        del n
    print("\n".join(out))
    blind = [st for st in sets if st.startswith("blind")]
    if blind:
        b = sets[blind[0]]
        limit = math.floor(0.02 * b["real"])
        print(f"\nReal clips flagged on the blind test (limit {limit} of {b['real']}, 2%):")
        for m in models:
            ks = [b[m][c].get("false_alarm_count", round(b[m][c]["false_alarms"] * b["real"])) for c in conds]
            worst = max(ks)
            lo, hi = wilson(worst, b["real"])
            print(f"- {m}: " + ", ".join(f"{c} {k}" for c, k in zip(conds, ks))
                  + f"; worst {worst} ({pct(worst / b['real'])}, 95% interval {pct(lo)} to {pct(hi)})")
        ns = b.get("band_limited_real")
        if ns is not None:
            print(f"\nBand-limited real stratum on the blind test ({ns} clips, limit {math.floor(0.02 * ns)}, 2%):")
            for m in models:
                ks = [b[m][c]["band_limited_real"].get("false_alarm_count") for c in conds]
                ks = [round((b[m][c]["band_limited_real"]["false_alarms"] or 0) * ns) if k is None else k for k, c in zip(ks, conds)]
                print(f"- {m}: " + ", ".join(f"{c} {k}" for c, k in zip(conds, ks)) + f"; worst {max(ks)}")
        groups = b[models[0]].get("clean_by_group")
        if groups:
            print("\nReal clips flagged on the blind test by source, clean:")
            for m in models:
                print(f"- {m}: " + ", ".join(f"{g} {pct(r['false_alarms'])}" for g, r in b[m]["clean_by_group"].items()))
    for k, v in rep.get("adoption", {}).items():
        if isinstance(v, dict) and "passes" in v:
            fails = [c + ("" if len(v["by_condition"][c]) < 3 else " (" + ", ".join(t for t, ok in v["by_condition"][c].items() if not ok) + ")")
                     for c, r in v["by_condition"].items() if not all(r.values())]
            print(f"\nAdoption, {k}: {'PASSES' if v['passes'] else 'does not pass'}"
                  + (f" (fails in: {', '.join(fails)})" if fails else ""))
    st = rep.get("signed_target", {})
    for k, v in st.items():
        if k != "rule":
            print(f"Signed milestone 5 target, {k}: {'met' if v['meets'] else 'not met'} "
                  f"({pct(v['caught'])} caught, {pct(v['false_alarms'])} flagged on ASVspoof clean)")


if __name__ == "__main__":
    main()
