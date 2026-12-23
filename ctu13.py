"""Test the detector on CTU-13: real university traffic with real botnets, recorded in 2011.

    python ctu13.py FOLDER     FOLDER holds the CTU-13 *.binetflow files

The model is the one beacon.py ships: trained on simulated networks, never on this data.
"""
import csv
import sys
from datetime import datetime
from pathlib import Path

import numpy as np
from sklearn.metrics import average_precision_score

from beacon import MIN_CONNECTIONS, features, rule, train

NETWORK = "147.32."  # the monitored university; we rank its machines, as an analyst there would


def read(path):
    """Return the TCP and UDP connections leaving the network, and the pairs labeled command and control."""
    log, bad = [], set()
    with open(path, encoding="utf-8", newline="") as flows:
        for row in csv.DictReader(flows):
            if row["Proto"] not in ("tcp", "udp") or not row["SrcAddr"].startswith(NETWORK):
                continue
            key = row["SrcAddr"], row["DstAddr"], row["Dport"]
            sent = float(row["SrcBytes"])
            log.append((datetime.fromisoformat(row["StartTime"].replace("/", "-")).timestamp(), *key, sent, float(row["TotBytes"]) - sent))
            if "From-Botnet" in row["Label"] and "-CC" in row["Label"]:
                bad.add(key)
    return log, bad


def main(folder):
    paths = sorted(Path(folder).glob("*.binetflow"))
    if not paths:
        sys.exit(f"error: no .binetflow files in {folder}")
    model = train()
    print(f"{'file':8}{'pairs':>8}{'C2 pairs':>10}{'scored':>8}  {'method':8}{'best rank':>10}{'in top 10':>11}{'in top 50':>11}{'avg precision':>15}")
    for path in paths:
        log, bad = read(path)
        keys, x = features(log)
        y = np.array([key in bad for key in keys])
        for name, s in (("rule", rule(x)), ("model", model.predict_proba(x)[:, 1])):
            ranks = np.flatnonzero(y[np.argsort(-s, kind="stable")]) + 1
            result = (f"{ranks[0]:10}{(ranks <= 10).sum():11}{(ranks <= 50).sum():11}{average_precision_score(y, s):15.3f}"
                      if len(ranks) else f"{'-':>10}   no C2 pair with {MIN_CONNECTIONS} connections")
            print(f"{path.stem:8}{len(keys):8}{len(bad):10}{y.sum():8}  {name:8}{result}", flush=True)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
