from flowpilot_workers.ml import AnomalyDetector, SeverityClassifier, detect_anomalies
from flowpilot_workers.ml.anomaly import zscore_anomalies


def test_zscore_fallback_flags_spike(monkeypatch):
    monkeypatch.setenv("FLOWPILOT_DISABLE_TF", "1")
    series = [10, 12, 11, 9, 10, 11, 12, 10, 95]
    out = detect_anomalies(series)
    assert out["backend"] == "zscore"
    assert out["isSpike"] and out["anomalies"][-1]["index"] == 8
    assert zscore_anomalies([1, 2]) == []


def test_severity_heuristic(monkeypatch):
    monkeypatch.setenv("FLOWPILOT_DISABLE_TF", "1")
    c = SeverityClassifier()
    assert c.backend == "heuristic"
    low = c.classify({"level": "warning", "users": 0, "events": 1, "frames": []})
    high = c.classify({"level": "fatal", "users": 5000, "events": 200000, "substatus": "regressed",
                       "exceptionType": "QueryException", "frames": [{"inApp": True}] * 10})
    order = ["low", "medium", "high", "critical"]
    assert order.index(high["label"]) > order.index(low["label"])
    assert high["label"] in ("high", "critical")


def test_detector_backend_without_tf(monkeypatch):
    monkeypatch.setenv("FLOWPILOT_DISABLE_TF", "1")
    assert AnomalyDetector().backend == "zscore"
