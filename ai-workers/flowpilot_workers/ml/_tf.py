"""Lazy TensorFlow import. Returns None when TF is not installed."""
from __future__ import annotations

import os


def load_tf():
    if os.environ.get("FLOWPILOT_DISABLE_TF") == "1":
        return None
    try:
        import tensorflow as tf  # type: ignore[import-not-found]
    except Exception:  # noqa: BLE001 - ImportError or broken CUDA libs
        return None
    return tf
