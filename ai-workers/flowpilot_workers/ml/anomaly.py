"""Error-frequency anomaly detection.

Input: a series of event counts per bucket (e.g. Sentry issue stats, hourly).
Backends:
  * "zscore"  - robust z-score using median/MAD (always available).
  * "tf"      - tiny dense autoencoder over sliding windows; flags windows
                whose reconstruction error is far above the training error.
                Used only when TensorFlow is importable and there is enough data.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from statistics import median
from typing import List, Sequence

from ._tf import load_tf


@dataclass
class Anomaly:
    index: int
    value: float
    score: float


def _robust_z(values: Sequence[float]) -> List[float]:
    med = median(values)
    mad = median([abs(v - med) for v in values]) or 1e-9
    return [0.6745 * (v - med) / mad for v in values]


def zscore_anomalies(values: Sequence[float], threshold: float = 3.5) -> List[Anomaly]:
    if len(values) < 5:
        return []
    zs = _robust_z(values)
    return [Anomaly(i, float(values[i]), round(z, 3)) for i, z in enumerate(zs) if z > threshold]


class AnomalyDetector:
    def __init__(self, window: int = 8, threshold: float = 3.5, epochs: int = 40) -> None:
        self.window, self.threshold, self.epochs = window, threshold, epochs
        self.tf = load_tf()

    @property
    def backend(self) -> str:
        return "tf" if self.tf is not None else "zscore"

    def detect(self, values: Sequence[float]) -> List[Anomaly]:
        values = [float(v) for v in values]
        if self.tf is None or len(values) < self.window * 4:
            return zscore_anomalies(values, self.threshold)
        return self._detect_tf(values)

    def _detect_tf(self, values: List[float]) -> List[Anomaly]:  # pragma: no cover - needs TF
        tf = self.tf
        scale = max(values) or 1.0
        xs = [[v / scale for v in values[i:i + self.window]] for i in range(len(values) - self.window + 1)]
        x = tf.constant(xs, dtype=tf.float32)
        model = tf.keras.Sequential([
            tf.keras.layers.Input(shape=(self.window,)),
            tf.keras.layers.Dense(4, activation="relu"),
            tf.keras.layers.Dense(self.window),
        ])
        model.compile(optimizer="adam", loss="mse")
        model.fit(x, x, epochs=self.epochs, verbose=0)
        err = tf.reduce_mean(tf.square(model(x) - x), axis=1).numpy().tolist()
        zs = _robust_z(err)
        out = []
        for i, z in enumerate(zs):
            if z > self.threshold:
                idx = i + self.window - 1
                out.append(Anomaly(idx, values[idx], round(z, 3)))
        return out


def detect_anomalies(values: Sequence[float], **kw) -> dict:
    d = AnomalyDetector(**kw)
    found = d.detect(values)
    return {"backend": d.backend, "anomalies": [a.__dict__ for a in found], "isSpike": bool(found and found[-1].index == len(values) - 1)}
