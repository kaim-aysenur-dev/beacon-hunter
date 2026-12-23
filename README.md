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
- **Is the wobble deliberate?** Honest software rarely randomizes its schedule. Implants add jitter to avoid looking regular, and that leaves a mark of its own.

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

4. Rank the pairs with a random forest trained on simulated networks.

The model is trained on the spot, which takes a few seconds. No model file is shipped, because loading a pickled model from the internet means running someone else's code.

## Results

**In short: the model works on simulated networks and fails on real ones.** Do not rely on it to find an intrusion yet. Both measurements are below.

### Simulated networks

Measured on 25 simulated networks the model never saw. The rule is what an analyst might write by hand: a rare destination, contacted on a regular beat.

| Beacons in the test networks | Method | Average precision | Caught in top 5 alerts | Caught in top 10 |
|:--|:--|--:|--:|--:|
| Jitter 0-50%, as in training | rule | 0.24 | 24% | 95% |
| | model | **0.91** | **89%** | **100%** |
| Jitter 0-15%, same as honest software | rule | 0.30 | 39% | 95% |
| | model | **0.59** | **65%** | **98%** |
| Jitter 50-90%, never seen in training | rule | 0.20 | 0% | 79% |
| | model | **0.99** | **99%** | **100%** |

The middle rows matter most. When a beacon keeps time exactly like honest software, the model is clearly weaker, because little in the timing separates the two. Reproduce the table with `python beacon.py evaluate`.

### Real traffic

We then ran the same model, unchanged, on all 13 recordings of [CTU-13](https://www.stratosphereips.org/datasets-ctu13): traffic of a real university from 2011, with real botnets and labeled command-and-control (C2) connections. We rank every pair of machines that starts inside the university and talks at least 12 times.

| Recording | Botnet | Pairs ranked | C2 pairs among them | Best C2 rank, rule | Best C2 rank, model |
|:--|:--|--:|--:|--:|--:|
| 42 | Neris | 5003 | 3 | **169** | 1097 |
| 43 | Neris | 3234 | 5 | **208** | 336 |
| 45 | Rbot | 3359 | 1 | **302** | 869 |
| 46 | Virut | 490 | 1 | 36 | **28** |
| 47 | DonBot | 1651 | 1 | 190 | **67** |
| 48 | Sogou | 373 | 1 | **143** | 335 |
| 49 | Murlo | 4377 | 2 | **368** | 377 |
| 50 | Neris | 4635 | 38 | **110** | 159 |
| 54 | Virut | 2133 | 4 | 579 | **15** |

Neither method puts a single C2 pair in the top 10 of any recording. In the top 50, the model finds 2 of the 56 and the rule finds 1. The other four recordings (44, 51, 52, 53) hold no C2 pair with 12 connections, so the tool cannot see them at all.

What we learned from the misses:

- **Real bots can be too regular for this model.** One of them called home about every 61 seconds with no jitter and identical sizes, and ranked 2458th. In our simulation only honest software was that tidy, so the model learned that perfect order is harmless.
- **Real networks are full of rare, regular and harmless traffic.** Mail clients that check for messages every five or ten minutes rank near the top in several recordings.
- **Most C2 pairs are too quiet.** Only 56 of the 342 labeled pairs reach 12 connections.

CTU-13 stores Argus flows, not Zeek logs, and the two tools split long connections differently. To reproduce the table, download the `.binetflow` files (2.6 GB) and run `python ctu13.py FOLDER`.

## Limits

- **It is not ready for real networks.** See the results on real traffic above. That test also has limits: one university, in 2011.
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
