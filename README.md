# beacon-hunter

**Find command-and-control beacons in Zeek logs.** An implant that wants to stay hidden still has to call home. It sleeps, wakes up, asks for orders and sleeps again. That rhythm is what this tool looks for.

```
$ python beacon.py simulate conn.log --seed 5001
$ python beacon.py score conn.log
```

It ranks every pair of machines in the log, most suspicious first, and shows why: how often they talk, how much the timing wobbles, and how many other machines visit the same destination.

## Why it is not trivial

Regular traffic is everywhere. Update checks, time sync and monitoring agents all call home on a schedule. "It is periodic" is therefore a poor alarm. Two questions do more work:

- **Who else goes there?** Software used by half the office talks to a destination many machines know. An implant usually talks to one that almost nobody else visits.
- **Does it look like this network's other software?** What counts as normal differs from one network to the next, so the tool learns it from your log instead of assuming it.

## How it works

1. Read a Zeek `conn.log`, in tab-separated or JSON form.
2. Group connections by source, destination and port. Pairs with fewer than 12 connections are skipped.
3. Describe each pair with eight numbers:

| Feature | Meaning |
|:--|:--|
| `jitter` | how much the time between connections varies |
| `on_beat` | share of gaps within 25% of the usual gap |
| `size_spread`, `reply_spread` | how much the bytes sent and received vary |
| `hours_active` | share of the 24 hours with any activity |
| `log_count`, `log_interval` | how many connections, and how far apart |
| `prevalence` | share of machines that visit the same destination |

4. Learn what is normal from the log itself. The tool makes up 600 beacons that would fit in this log, and trains a random forest to tell them from the pairs that are really there.
5. Score each pair with a forest that did not see it, and rank them.

Training happens on the spot, on your log only. No model file is shipped, because loading a pickled model from the internet means running someone else's code. The log needs at least 20 pairs with 12 connections, and 10 minutes of traffic.

## Results

**In short: on real traffic, a C2 connection reached the top 10 in 5 of 9 recordings. Most C2 connections are still missed.** Use it to choose where to look first, not to decide that a network is clean.

### Real traffic

[CTU-13](https://www.stratosphereips.org/datasets-ctu13) is traffic of a real university from 2011, with real botnets and labeled command-and-control (C2) connections. We rank every pair of machines that starts inside the university and talks at least 12 times. The rule is what an analyst might write by hand: a rare destination, contacted on a regular beat.

| Recording | Botnet | Pairs ranked | C2 pairs among them | Best C2 rank, rule | Best C2 rank, 1.0 | Best C2 rank, now |
|:--|:--|--:|--:|--:|--:|--:|
| **Held out** | | | | | | |
| 42 | Neris | 5003 | 3 | 169 | 1097 | **6** |
| 43 | Neris | 3234 | 5 | 208 | 336 | **2** |
| 45 | Rbot | 3359 | 1 | 302 | 869 | **103** |
| 46 | Virut | 490 | 1 | 36 | 28 | **9** |
| **Used for development** | | | | | | |
| 47 | DonBot | 1651 | 1 | 190 | 67 | **4** |
| 48 | Sogou | 373 | 1 | **143** | 335 | 313 |
| 49 | Murlo | 4377 | 2 | 368 | 377 | **26** |
| 50 | Neris | 4635 | 38 | 110 | 159 | **2** |
| 54 | Virut | 2133 | 4 | 579 | **15** | 60 |

Version 1.0 learned from simulated networks only, and failed here: no C2 pair in any top 10. In our simulation only honest software was perfectly regular, so it took perfect order for harmless. Real bots are often exactly that regular. Learning from the log itself fixed much of this.

How far to trust the table:

- We designed the new method on the five development recordings, then measured the held-out four once. We had already seen how version 1.0 scored on them.
- The held-out recordings are not fully independent. They come from the same university, and Neris and Virut appear in both groups.
- Counting every C2 pair, 7 of 56 reach a top 10 and 8 reach a top 50. An infected machine usually has several, and one is enough to find it.
- Only 56 of the 342 labeled C2 pairs reach 12 connections. The other four recordings (44, 51, 52, 53) hold none, so the tool cannot see them at all.

CTU-13 stores Argus flows, not Zeek logs, and the two tools split long connections differently. To reproduce the table, download the `.binetflow` files (2.6 GB) and run `python ctu13.py FOLDER`.

### Simulated networks

25 simulated networks, with planted beacons and honest software that also calls home.

| Beacons | Method | Average precision | Caught in top 5 alerts | Caught in top 10 |
|:--|:--|--:|--:|--:|
| Jitter 0-50% | rule | 0.24 | 24% | 95% |
| | model | **0.38** | **47%** | **97%** |
| Jitter 0-15%, same as honest software | rule | 0.30 | 39% | 95% |
| | model | **0.35** | **47%** | 95% |
| Jitter 50-90% | rule | 0.20 | 0% | 79% |
| | model | **0.22** | **7%** | **89%** |

Version 1.0 scored far higher here (0.91 in the first row) because it had studied this very simulation. That is why we no longer judge the tool by it. Reproduce the table with `python beacon.py evaluate`, which takes several minutes.

## Limits

- **It misses more than it finds.** See the results above. They cover one university in 2011; current implants and networks differ.
- It treats your own traffic as normal. If many machines are already infected the same way, their beacons look normal too.
- A beacon hidden behind a popular cloud service or CDN shares its destination with many machines, so `prevalence` stops helping.
- Implants that sleep for many hours leave fewer than 12 connections a day and are skipped. Use a longer log.
- A high score is a reason to look, not a verdict. Rare, regular and harmless software exists.

## Install

Python 3.11 or newer.

```
pip install -r requirements.txt
python beacon.py score /path/to/conn.log --top 20
```

Or without installing Python packages:

```
docker run --rm -v "$PWD:/logs:ro" ghcr.io/kaim-aysenur-dev/beacon-hunter score /logs/conn.log
```

## Test

```
pip install pytest
pytest
```

## Background

- MITRE ATT&CK: [Command and Control](https://attack.mitre.org/tactics/TA0011/), [Application Layer Protocol](https://attack.mitre.org/techniques/T1071/)
- [Zeek conn.log reference](https://docs.zeek.org/en/master/logs/conn.html)
- S. García, M. Grill, J. Stiborek, A. Zunino, [An empirical comparison of botnet detection methods](https://doi.org/10.1016/j.cose.2014.05.011), Computers & Security 45, 2014: the source of CTU-13

For defense, research and learning. Analyze only traffic you are allowed to see.
