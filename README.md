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

## Limits

- **The numbers come from simulation.** They show that the method works on the traffic we described, not how it performs on your network. Expect worse results on real logs.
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
docker build -t beacon-hunter .
docker run --rm -v "$PWD:/logs:ro" beacon-hunter score /logs/conn.log
```

## Test

```
pip install pytest
pytest
```

## Background

- MITRE ATT&CK: [Command and Control](https://attack.mitre.org/tactics/TA0011/), [Application Layer Protocol](https://attack.mitre.org/techniques/T1071/)
- [Zeek conn.log reference](https://docs.zeek.org/en/master/logs/conn.html)

For defense, research and learning. Analyze only traffic you are allowed to see.
