"""Closed-set scores and conservative bounds. Ratios are fractions or None."""
from collections import Counter

NEG, POS = "BENIGN", "MALICIOUS"


def ratio(a, b):
    return a / b if b else None


def score(rows, field="prediction"):
    counts = Counter()
    for row in rows:
        truth = row["truth"]
        if truth not in (NEG, POS):
            raise ValueError("Binary ground truth required")
        counts[truth] += 1
        pred = row.get(field)
        if row.get("matched") is False:
            counts["missing"] += 1
        elif row.get("error") or pred not in (NEG, POS, "UNKNOWN", "SUSPICIOUS"):
            counts["error"] += 1
        elif pred in ("UNKNOWN", "SUSPICIOUS"):
            counts[pred] += 1
        else:
            counts[("T" if truth == pred else "F") + ("P" if pred == POS else "N")] += 1
    tp, tn, fp, fn = (counts[k] for k in ("TP", "TN", "FP", "FN"))
    n = len(rows)
    valid = tp + tn + fp + fn
    return dict(n=n, tp=tp, tn=tn, fp=fp, fn=fn,
                accuracy=ratio(tp+tn, valid), precision=ratio(tp, tp+fp),
                recall=ratio(tp, tp+fn), detection_rate=ratio(tp, tp+fn),
                f1=ratio(2*tp, 2*tp+fp+fn), fpr=ratio(fp, fp+tn), fnr=ratio(fn, tp+fn),
                coverage=ratio(valid, n), accuracy_lower=ratio(tp+tn, n),
                recall_lower=ratio(tp, counts[POS]), fpr_upper=ratio(counts[NEG]-tn, counts[NEG]),
                missing=counts["missing"], error_rate=ratio(counts["error"], n),
                unknown_rate=ratio(counts["UNKNOWN"], n),
                suspicious_rate=ratio(counts["SUSPICIOUS"], n),
                audit_matching_rate=ratio(n-counts["missing"], n)
                if all(type(r.get("matched")) is bool for r in rows) else None)
