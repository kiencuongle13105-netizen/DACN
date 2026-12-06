"""Compute scenario-level metrics from manually verified ground-truth CSV."""
import csv,sys,json,statistics
from collections import defaultdict
def evaluate(rows):
    out={}
    for name,items in rows.items():
        pos=[r for r in items if r["label"]=="malicious"]
        neg=[r for r in items if r["label"]=="benign"]
        tp=sum(r["detected"]=="1" for r in pos)
        fp=sum(r["detected"]=="1" for r in neg)
        times=[float(r["latency_ms"]) for r in pos if r["detected"]=="1" and r["latency_ms"]]
        rate=lambda n,d:100*n/d if d else None
        out[name]={"n":len(items),"TP":tp,"FN":len(pos)-tp,"FP":fp,"TN":len(neg)-fp,"DR_pct":rate(tp,len(pos)),"FPR_pct":rate(fp,len(neg)),"median_latency_ms":statistics.median(times) if times else None,"containment_pct":rate(sum(r["verified_stopped"]=="1" for r in pos),len(pos)) if pos and all(r["verified_stopped"] in ("0","1") for r in pos) else None,"missed_cases":[{"case_id":r["case_id"],"notes":r["notes"]} for r in pos if r["detected"]=="0"]}
    return out
if __name__=="__main__":
    groups=defaultdict(list)
    with open(sys.argv[1],encoding="utf-8-sig",newline="") as f:
        for r in csv.DictReader(f):
            if r["label"] not in ("malicious","benign") or r["detected"] not in ("0","1"): raise ValueError("invalid label/detected")
            groups[r["system"]].append(r)
    print(json.dumps(evaluate(groups),indent=2,ensure_ascii=False))
