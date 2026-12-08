"""Issue severity classification from stack-trace features.

Features: level, in-app frame ratio, frame depth, exception type keywords,
user count, event count, regression flag. The heuristic is the default and
the fallback; a TF/Keras model can be loaded from FLOWPILOT_SEVERITY_MODEL
(a .keras file trained on your own labelled history).
"""
from __future__ import annotations

import math
import os
from typing import Any, Dict, List

from ._tf import load_tf

LABELS = ["low", "medium", "high", "critical"]
_CRITICAL_TYPES = ("OutOfMemory", "Segmentation", "DatabaseError", "PDOException", "QueryException", "Deadlock", "Integrity")
_LEVELS = {"debug": 0, "info": 0, "warning": 1, "error": 2, "fatal": 3}


def features(issue: Dict[str, Any]) -> List[float]:
    frames = issue.get("frames") or []
    in_app = sum(1 for f in frames if isinstance(f, dict) and (f.get("inApp") or f.get("in_app")))
    ex_type = str(issue.get("exceptionType", ""))
    return [
        _LEVELS.get(str(issue.get("level", "error")).lower(), 2) / 3.0,
        (in_app / len(frames)) if frames else 0.0,
        min(len(frames), 100) / 100.0,
        1.0 if any(k.lower() in ex_type.lower() for k in _CRITICAL_TYPES) else 0.0,
        math.log10(float(issue.get("users", 0)) + 1) / 5.0,
        math.log10(float(issue.get("events", 0)) + 1) / 6.0,
        1.0 if issue.get("substatus") == "regressed" else 0.0,
    ]


class SeverityClassifier:
    def __init__(self) -> None:
        self.model = None
        tf = load_tf()
        path = os.environ.get("FLOWPILOT_SEVERITY_MODEL")
        if tf is not None and path and os.path.exists(path):  # pragma: no cover - needs TF
            self.model = tf.keras.models.load_model(path)

    @property
    def backend(self) -> str:
        return "tf" if self.model is not None else "heuristic"

    def classify(self, issue: Dict[str, Any]) -> Dict[str, Any]:
        x = features(issue)
        if self.model is not None:  # pragma: no cover
            probs = self.model.predict([x], verbose=0)[0].tolist()
            idx = max(range(len(probs)), key=probs.__getitem__)
            return {"label": LABELS[idx], "score": round(float(probs[idx]), 3), "backend": "tf", "features": x}
        w = [0.30, 0.05, 0.02, 0.20, 0.20, 0.13, 0.10]
        s = sum(a * b for a, b in zip(w, x))
        label = LABELS[0] if s < 0.25 else LABELS[1] if s < 0.45 else LABELS[2] if s < 0.65 else LABELS[3]
        return {"label": label, "score": round(s, 3), "backend": "heuristic", "features": x}
