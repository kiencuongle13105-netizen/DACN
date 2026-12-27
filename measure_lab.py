"""Measure local Python and Defender during the fixed three-child V5 demo."""
import sys
import time
import threading
import psutil
from benchmark_v5 import folder, save
import lab_response_benchmark as lab


def sample(stop, rows):
    targets = {"python": psutil.Process()}
    for p in psutil.process_iter(["name"]):
        if (p.info["name"] or "").lower() == "msmpeng.exe":
            targets["MsMpEng"] = p
    while True:
        for name, p in targets.items():
            row = dict(name=name, t=time.time())
            try:
                if not p.is_running():
                    continue
                cpu = p.cpu_times()
                row.update(cpu_s=cpu.user + cpu.system)
                row.update(rss_mb=p.memory_info().rss / 1048576)
            except psutil.Error as exc:
                row["error"] = type(exc).__name__
            rows.append(row)
        if stop.wait(.5):
            return


if __name__ == "__main__":
    if len(sys.argv) != 1:
        raise SystemExit("No arguments accepted")
    out = folder("resources")
    print(out, flush=True)
    stop = threading.Event()
    rows = []
    thread = threading.Thread(target=sample, args=(stop, rows), daemon=True)
    thread.start()
    try:
        lab.main()
    finally:
        stop.set()
        thread.join(5)
        save(out/"samples.json", dict(cores=psutil.cpu_count(), rows=rows))
