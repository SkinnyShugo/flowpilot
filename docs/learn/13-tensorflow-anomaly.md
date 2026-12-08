# 13 — TensorFlow anomaly module

> **Course:** [index](00-index.md) · previous: [12](12-python-crypto.md) · next: [14 — React app and auth](14-react-app-auth.md)

## Learning goals

- Detect spikes with a robust z-score (median/MAD) — no ML needed.
- Read a tiny Keras autoencoder: tensors, layers, `fit`, reconstruction error.
- Make a heavy optional dependency degrade gracefully.
- Know the risk of loading model files.

## Files covered

| File | What it does |
|---|---|
| `ai-workers/flowpilot_workers/ml/_tf.py` | lazy, optional TensorFlow import |
| `ai-workers/flowpilot_workers/ml/anomaly.py` | z-score and autoencoder detectors |
| `ai-workers/flowpilot_workers/ml/severity.py` | issue severity features |

## Concepts first

**Robust z-score.** A normal z-score uses mean and standard deviation, which a
single huge spike distorts. Median and **MAD** (median absolute deviation)
ignore outliers; `0.6745 * (x - median) / MAD` is comparable to a z-score.
Above 3.5 ⇒ anomaly.

**Tensors.** N-dimensional arrays (`tf.constant(list, dtype=tf.float32)`).

**Autoencoder.** A network trained to output its own input through a narrow
middle layer. It learns "normal" patterns; inputs it reconstructs badly
(high error) are unusual.

**Sliding windows.** `[v[i:i+8] for i in …]` turns a series into overlapping
8-value samples.

**Optional imports.** `try: import tensorflow` inside a function, returning
`None` on failure, keeps the worker usable without a 500 MB dependency.

## The code, walked through

<!-- excerpt path="ai-workers/flowpilot_workers/ml/_tf.py" from="def load_tf():" lines="8" -->
`ai-workers/flowpilot_workers/ml/_tf.py` lines 7–14

```python
def load_tf():
    if os.environ.get("FLOWPILOT_DISABLE_TF") == "1":
        return None
    try:
        import tensorflow as tf  # type: ignore[import-not-found]
    except Exception:  # noqa: BLE001 - ImportError or broken CUDA libs
        return None
    return tf
```
<!-- /excerpt -->

`except Exception` (not just `ImportError`) because broken GPU libraries raise
other errors at import. `FLOWPILOT_DISABLE_TF=1` forces the fallback.

<!-- excerpt path="ai-workers/flowpilot_workers/ml/anomaly.py" from="def _robust_z(" to="^    return \[Anomaly\(i" -->
`ai-workers/flowpilot_workers/ml/anomaly.py` lines 27–37

```python
def _robust_z(values: Sequence[float]) -> List[float]:
    med = median(values)
    mad = median([abs(v - med) for v in values]) or 1e-9
    return [0.6745 * (v - med) / mad for v in values]


def zscore_anomalies(values: Sequence[float], threshold: float = 3.5) -> List[Anomaly]:
    if len(values) < 5:
        return []
    zs = _robust_z(values)
    return [Anomaly(i, float(values[i]), round(z, 3)) for i, z in enumerate(zs) if z > threshold]
```
<!-- /excerpt -->

`or 1e-9` avoids division by zero for a flat series.

<!-- excerpt path="ai-workers/flowpilot_workers/ml/anomaly.py" from="    def detect(self, values" to="^        return out" -->
`ai-workers/flowpilot_workers/ml/anomaly.py` lines 49–74

```python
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
```
<!-- /excerpt -->

1. Too little data (< 4 windows) or no TF ⇒ z-score.
2. Scale to [0, 1] by the max (networks like small numbers).
3. Windows → tensor `x` of shape `(n, 8)`.
4. `Dense(4, relu)` compresses 8 → 4, `Dense(8)` reconstructs.
5. Train on `x → x` with mean squared error for 40 epochs.
6. Per-window reconstruction error → robust z-score → windows above the
   threshold; report the window's *last* index (the newest point).

## Why it is designed this way

Most installs never need TensorFlow; the z-score is good, explainable and
instant. The autoencoder is there for seasonal patterns the z-score misses,
and is trained per call on that issue's own history (no model file needed).

## Security notes

`FLOWPILOT_SEVERITY_MODEL` loads a Keras file: model files can execute code on
load. Only load operator-controlled models (SECURITY.md FP-P11). Input size is
capped at 10 000 values in the handler.

## Try it

```bash
cd ai-workers
python -c "from flowpilot_workers.ml import detect_anomalies; print(detect_anomalies([3,4,3,5,4,3,4,60]))"
pip install -e ".[ml]"     # optional: then the backend switches to "tf" for long series
python -m pytest -q tests/test_ml.py
```

## Recap

- Median/MAD z-score is the always-available baseline.
- Autoencoder: learn normal, flag high reconstruction error.
- Optional heavy deps: lazy import, env kill-switch, identical output shape.
- Model files are code; trust them accordingly.
