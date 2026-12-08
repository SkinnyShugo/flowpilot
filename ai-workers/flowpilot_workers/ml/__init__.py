"""Optional ML: anomaly detection on error frequency and issue severity.

TensorFlow is an optional extra (`pip install flowpilot-workers[ml]`). Every
model here has a dependency-free fallback so the worker runs without TF.
"""
from .anomaly import AnomalyDetector, detect_anomalies  # noqa: F401
from .severity import SeverityClassifier  # noqa: F401
