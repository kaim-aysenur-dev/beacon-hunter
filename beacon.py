"""Find command-and-control beacons in Zeek conn.log files.

    python beacon.py score conn.log     rank the connections in a real log
    python beacon.py evaluate           measure the detector on simulated networks
    python beacon.py simulate out.log   write one simulated network as a Zeek log
"""
import argparse
import json
import math
import random
import sys
from collections import defaultdict

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import average_precision_score
from sklearn.model_selection import KFold

MIN_CONNECTIONS = 12  # fewer than this says nothing about rhythm
MIN_PAIRS = 20  # the model learns what is normal from the log itself, so it needs some of it
MIN_WINDOW = 600  # seconds the log must cover
DAY = 86400
FEATURES = ["jitter", "on_beat", "size_spread", "reply_spread", "hours_active", "log_count", "log_interval", "prevalence"]
COLUMNS = ["ts", "id.orig_h", "id.resp_h", "id.resp_p", "orig_bytes", "resp_bytes"]


# --- reading -----------------------------------------------------------------

def _number(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0  # Zeek writes "-" when a size is unknown


def read_zeek(path):
    """Yield (ts, source, destination, port, bytes out, bytes in) from a TSV or JSON conn.log."""
    fields = None
    with open(path, encoding="utf-8", errors="replace") as log:
        for number, line in enumerate(log, 1):
            line = line.rstrip("\n")
            if line.startswith("#fields"):
                fields = line.split("\t")[1:]
                missing = [c for c in COLUMNS if c not in fields]
                if missing:
                    raise ValueError(f"{path}: conn.log has no column {', '.join(missing)}")
            if not line or line.startswith("#"):
                continue
            if line.startswith("{"):
                row = json.loads(line)
            elif fields:
                row = dict(zip(fields, line.split("\t")))
            else:
                raise ValueError(f"{path}, line {number}: not a Zeek conn.log (no #fields header, not JSON)")
            if any(row.get(c) is None for c in COLUMNS[:4]):
                continue
            yield (float(row["ts"]), row["id.orig_h"], row["id.resp_h"], str(row["id.resp_p"]),
                   _number(row.get("orig_bytes")), _number(row.get("resp_bytes")))


# --- features ----------------------------------------------------------------

def _spread(values):
    """Median absolute deviation over the median: 0 is perfectly regular, outliers barely matter."""
    middle = np.median(values)
    return float(min(np.median(np.abs(values - middle)) / middle, 5)) if middle > 0 else 0.0


def describe(ts, out, back, prevalence):
    """One feature row. The connections must be in time order."""
    gaps = np.diff(ts)
    middle = float(np.median(gaps))
    return [
        _spread(gaps),
        float(np.mean(np.abs(gaps - middle) <= 0.25 * middle)) if middle > 0 else 0.0,
        _spread(out),
        _spread(back),
        len(set((ts // 3600 % 24).astype(int))) / 24,
        math.log10(len(ts)),
        math.log10(max(middle, 0.1)),
        prevalence,
    ]


def features(connections):
    """Turn connections into one feature row per (source, destination, port)."""
    pairs, sources, visitors = defaultdict(list), set(), defaultdict(set)
    for ts, src, dst, port, out, back in connections:
        pairs[src, dst, port].append((ts, out, back))
        sources.add(src)
        visitors[dst].add(src)
    keys, rows = [], []
    for key, seen in pairs.items():
        if len(seen) < MIN_CONNECTIONS:
            continue
        keys.append(key)
        rows.append(describe(*np.array(sorted(seen)).T, len(visitors[key[1]]) / len(sources)))
    return keys, np.array(rows).reshape(-1, len(FEATURES))


# --- simulated networks ------------------------------------------------------

def _periodic(rng, interval, jitter, drop=0.0, start=0.0, end=DAY):
    now = start + rng.uniform(0, interval)
    while now < end:
        if rng.random() >= drop:
            yield now
        now += interval * rng.uniform(1 - jitter, 1 + jitter)


def simulate(seed, hosts=30, beacon_jitter=(0.0, 0.5)):
    """One day of one network. Returns connections and the set of malicious (source, destination, port)."""
    rng, log, bad = random.Random(seed), [], set()
    names = [f"10.0.0.{i + 10}" for i in range(hosts)]
    address = lambda: f"203.0.113.{rng.randrange(1, 255)}:{rng.randrange(10**6)}"  # unique label, documentation range
    sites = [address() for _ in range(60)]
    for host in names:  # people browsing in working hours: bursts, then silence
        for site in rng.sample(sites, 8):
            now = 8 * 3600 + rng.uniform(0, 7200)
            while now < 18 * 3600:
                for _ in range(rng.randrange(1, 9)):
                    now += rng.expovariate(1 / 4)
                    log.append((now, host, site, "443", rng.lognormvariate(6.5, 1), rng.lognormvariate(9, 1.6)))
                now += rng.lognormvariate(7.6, 1.1)
    for _ in range(6):  # software that phones home from many machines
        dst, interval, size = address(), rng.choice([60, 300, 600, 900, 1800, 3600]), rng.uniform(150, 900)
        for host in rng.sample(names, rng.randrange(hosts // 4, hosts)):
            for t in _periodic(rng, interval, rng.uniform(0, 0.1)):
                log.append((t, host, dst, "443", size * rng.uniform(0.98, 1.02), size * rng.uniform(1.5, 1.7)))
    for _ in range(5):  # the hard case: honest software with a private heartbeat on one or two machines
        dst, size, reply, noise = address(), rng.uniform(150, 900), rng.uniform(0.5, 3), rng.uniform(0.02, 0.25)
        interval, jitter = 10 ** rng.uniform(math.log10(45), math.log10(3000)), rng.uniform(0, 0.15)
        for host in rng.sample(names, rng.choice([1, 1, 1, 2])):
            for t in _periodic(rng, interval, jitter, rng.uniform(0, 0.1), rng.uniform(0, DAY / 3)):
                log.append((t, host, dst, "443", size * rng.uniform(1 - noise, 1 + noise), size * reply * rng.uniform(1 - noise, 1 + noise)))
    for _ in range(3):  # beacons: regular sleep plus jitter, missed check-ins, an occasional task
        dst, size, reply, noise = address(), rng.uniform(150, 900), rng.uniform(0.5, 3), rng.uniform(0.02, 0.25)
        interval = 10 ** rng.uniform(math.log10(45), math.log10(3000))
        jitter, drop, start = rng.uniform(*beacon_jitter), rng.uniform(0, 0.15), rng.uniform(0, DAY / 3)
        for host in rng.sample(names, rng.choice([1, 1, 1, 2])):
            bad.add((host, dst, "443"))
            for t in _periodic(rng, interval, jitter, drop, start):
                task = rng.random() < 0.04
                log.append((t, host, dst, "443", size * rng.uniform(1 - noise, 1 + noise) * (rng.uniform(5, 60) if task else 1),
                            size * reply * rng.uniform(1 - noise, 1 + noise) * (rng.uniform(2, 20) if task else 1)))
    return log, bad


# --- detecting ---------------------------------------------------------------

def imitate(rng, start, end, sources):
    """One made-up beacon, as a feature row: what an implant in this log could look like."""
    window = end - start
    while True:
        interval = 10 ** rng.uniform(1, math.log10(max(min(3600, window / 13), 11)))
        first = start + rng.uniform(0, 0.5) * window
        last = min(end, first + rng.uniform(0.3, 1) * window)
        jitter = rng.choice([0, rng.uniform(0, 0.05), rng.uniform(0, 0.5)])  # many real implants use none at all
        drop = rng.choice([0, rng.uniform(0, 0.15)])
        noise = rng.choice([0, rng.uniform(0, 0.05), rng.uniform(0, 0.25)])
        reply_noise = rng.choice([0, noise, rng.uniform(0, 0.25)])
        size, reply = 10 ** rng.uniform(2.2, 3.5), 10 ** rng.uniform(2, 4)
        planned = int((last - first) / interval) + 1
        ts = first + np.cumsum(interval * rng.uniform(1 - jitter, 1 + jitter, planned))
        ts = ts[(ts < last) & (rng.random(planned) >= drop)]
        n = len(ts)
        if n < MIN_CONNECTIONS:
            continue
        out = size * rng.uniform(1 - noise, 1 + noise, n)
        back = reply * rng.uniform(1 - reply_noise, 1 + reply_noise, n)
        task = rng.random(n) < rng.choice([0, 0.04])
        out[task] *= rng.uniform(2, 30)
        back[task] *= rng.uniform(2, 30)
        return describe(ts, out.round(), back.round(), rng.integers(1, 4) / sources)


def rank(connections, imitations=600):
    """Return keys, features and scores. The model learns to tell made-up beacons from this log's own traffic.

    Each pair is scored by a model that did not see it, so a real beacon is not learned as normal.
    """
    connections = list(connections)
    keys, x = features(connections)
    if len(keys) < MIN_PAIRS:
        raise ValueError(f"only {len(keys)} pairs of machines talked at least {MIN_CONNECTIONS} times; at least {MIN_PAIRS} are needed")
    times = [c[0] for c in connections]
    if max(times) - min(times) < MIN_WINDOW:
        raise ValueError(f"the log covers less than {MIN_WINDOW // 60} minutes")
    rng, sources = np.random.default_rng(0), len({c[1] for c in connections})
    fake = np.array([imitate(rng, min(times), max(times), sources) for _ in range(imitations)])
    scores = np.zeros(len(keys))
    for seen, held_out in KFold(5, shuffle=True, random_state=0).split(x):
        forest = RandomForestClassifier(300, min_samples_leaf=3, class_weight="balanced_subsample", random_state=0, n_jobs=-1)
        forest.fit(np.vstack([x[seen], fake]), np.repeat([0, 1], [len(seen), len(fake)]))
        scores[held_out] = forest.predict_proba(x[held_out])[:, 1]
    return keys, x, scores


def rule(x):
    """The baseline an analyst would write by hand: a rare destination, contacted on a regular beat."""
    return (x[:, FEATURES.index("prevalence")] <= 0.1) + x[:, FEATURES.index("on_beat")]


def caught_in_top(scores, y, network, k):
    """Share of beacons an analyst sees when reading only the k highest alerts per network."""
    hit = sum(y[network == n][np.argsort(-scores[network == n], kind="stable")[:k]].sum() for n in set(network))
    return hit / y.sum()


def evaluate(seeds=range(1000, 1025)):
    tests = [("jitter 0-50%", (0.0, 0.5)), ("jitter 0-15%, same as honest software", (0.0, 0.15)), ("jitter 50-90%", (0.5, 0.9))]
    print(f"{'beacons in simulated networks':40}{'method':8}{'avg precision':>15}{'in top 5':>10}{'in top 10':>11}")
    for title, jitter in tests:
        x, y, scores, network = measure(seeds, jitter)
        for name, s in (("rule", rule(x)), ("model", scores)):
            print(f"{title:40}{name:8}{average_precision_score(y, s):15.2f}"
                  f"{caught_in_top(s, y, network, 5):10.0%}{caught_in_top(s, y, network, 10):11.0%}")


def measure(seeds, jitter=(0.0, 0.5)):
    """Rank simulated networks. Returns features, truth, scores and the network each pair belongs to."""
    parts = []
    for seed in seeds:
        log, bad = simulate(seed, beacon_jitter=jitter)
        keys, x, scores = rank(log)
        parts.append((x, [key in bad for key in keys], scores, [seed] * len(keys)))
    return tuple(np.concatenate(part) for part in zip(*parts))


def score(path, top):
    keys, x, s = rank(read_zeek(path))
    print(f"{'score':>5}  {'source':16}{'destination':28}{'port':6}{'count':>6}{'every':>9}{'jitter':>8}{'seen by':>9}")
    for i in np.argsort(-s, kind="stable")[:top]:
        f = dict(zip(FEATURES, x[i]))
        print(f"{s[i]:5.2f}  {keys[i][0]:16}{keys[i][1]:28}{keys[i][2]:6}{10 ** f['log_count']:6.0f}"
              f"{10 ** f['log_interval']:8.0f}s{f['jitter']:8.0%}{f['prevalence']:9.0%}")


def write_log(path, seed):
    log, bad = simulate(seed)
    with open(path, "w", encoding="utf-8", newline="\n") as out:
        out.write("#separator \\x09\n#fields\t" + "\t".join(COLUMNS) + "\n")
        for ts, src, dst, port, sent, back in sorted(log):
            out.write(f"{ts:.6f}\t{src}\t{dst}\t{port}\t{sent:.0f}\t{back:.0f}\n")
    print(f"{len(log)} connections written to {path}\nplanted beacons:")
    for key in sorted(bad):
        print("  ", *key)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    p = commands.add_parser("score")
    p.add_argument("log")
    p.add_argument("--top", type=int, default=10)
    commands.add_parser("evaluate")
    p = commands.add_parser("simulate")
    p.add_argument("log")
    p.add_argument("--seed", type=int, default=7)
    args = parser.parse_args()
    try:
        {"score": lambda: score(args.log, args.top), "evaluate": evaluate, "simulate": lambda: write_log(args.log, args.seed)}[args.command]()
    except (OSError, ValueError) as error:
        sys.exit(f"error: {error}")
