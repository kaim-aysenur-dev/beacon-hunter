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


def test_model_beats_the_rule_on_unseen_networks():
    model = beacon.train(range(15))
    x, y, network = beacon.dataset(range(2000, 2006))
    score = model.predict_proba(x)[:, 1]
    assert beacon.caught_in_top(score, y, network, 10) >= 0.9
    assert beacon.average_precision_score(y, score) > beacon.average_precision_score(y, beacon.rule(x)) + 0.2
