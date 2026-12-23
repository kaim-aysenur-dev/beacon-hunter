import json

import numpy as np
import pytest

import beacon

ROW = {"ts": 1.5, "id.orig_h": "10.0.0.1", "id.resp_h": "203.0.113.5", "id.resp_p": 443, "orig_bytes": 10, "resp_bytes": 20}


def test_reads_tsv_and_json_the_same(tmp_path):
    tsv, js = tmp_path / "a.log", tmp_path / "b.log"
    tsv.write_text("#fields\t" + "\t".join(ROW) + "\n" + "\t".join(map(str, ROW.values())) + "\n#close\n")
    js.write_text(json.dumps(ROW) + "\n")
    assert list(beacon.read_zeek(tsv)) == list(beacon.read_zeek(js)) == [(1.5, "10.0.0.1", "203.0.113.5", "443", 10.0, 20.0)]


def test_unknown_size_is_zero(tmp_path):
    log = tmp_path / "a.log"
    log.write_text("#fields\t" + "\t".join(ROW) + "\n1.5\t10.0.0.1\t203.0.113.5\t443\t-\t-\n")
    assert next(beacon.read_zeek(log))[4:] == (0.0, 0.0)


@pytest.mark.parametrize("text", ["hello\n", "#fields\tts\tuid\n"])
def test_rejects_files_that_are_not_conn_logs(tmp_path, text):
    log = tmp_path / "a.log"
    log.write_text(text)
    with pytest.raises(ValueError):
        list(beacon.read_zeek(log))


def test_features_of_a_perfect_beat():
    keys, x = beacon.features([(i * 60.0, "a", "b", "443", 100, 200) for i in range(20)])
    f = dict(zip(beacon.FEATURES, x[0]))
    assert keys == [("a", "b", "443")]
    assert f["jitter"] == 0 and f["on_beat"] == 1 and f["size_spread"] == 0
    assert 10 ** f["log_interval"] == pytest.approx(60)


def test_short_and_empty_logs_give_no_rows():
    assert beacon.features([(i, "a", "b", "443", 1, 1) for i in range(5)])[1].shape == (0, len(beacon.FEATURES))
    assert beacon.features([])[0] == []


def test_simultaneous_connections_do_not_break():
    _, x = beacon.features([(5.0, "a", "b", "443", 0, 0)] * 20)
    assert np.isfinite(x).all()


def test_rank_refuses_logs_too_small_to_learn_from():
    with pytest.raises(ValueError, match="pairs"):
        beacon.rank([(i * 60.0, "a", "b", "443", 1, 1) for i in range(20)])
    with pytest.raises(ValueError, match="minutes"):
        beacon.rank([(float(i), "a", str(d), "443", 1, 1) for i in range(20) for d in range(25)])


def test_model_beats_the_rule_on_simulated_networks():
    x, y, score, network = beacon.measure(range(2000, 2004))
    assert beacon.caught_in_top(score, y, network, 10) >= 0.8
    assert beacon.caught_in_top(score, y, network, 5) > beacon.caught_in_top(beacon.rule(x), y, network, 5)


def test_perfect_regularity_is_suspicious():
    """Version 1.0 called this harmless and missed a real bot because of it."""
    log, _ = beacon.simulate(3)
    bot = ("10.0.0.10", "198.51.100.7", "3389")
    log += [(i * 61.0, *bot, 300, 500) for i in range(1000)]
    keys, _, score = beacon.rank(log)
    assert bot in [keys[i] for i in np.argsort(-score)[:10]]
