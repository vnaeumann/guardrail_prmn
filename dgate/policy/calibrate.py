"""Temperature scaling and equal-mass ECE for severity probabilities.

Pure numpy: no sklearn, no scipy. ``calibrate`` fits one temperature on the
supplied rows and returns the calibrated probabilities, their ECE and the
fitted temperature. Per-type and per-bucket fits are the caller's split.
"""

from __future__ import annotations

import math
from typing import NamedTuple

import numpy as np


class CalibrationResult(NamedTuple):
    probabilities: np.ndarray
    ece: float
    temperature: float


def fit_temperature(probabilities, labels) -> float:
    """Return the temperature that minimises negative log-likelihood."""
    probs = _as_probabilities(probabilities)
    target = _as_labels(labels, probs.shape[0], probs.shape[1])
    logits = np.log(np.clip(probs, 1e-12, 1.0))
    # shortcut: fixed 0.05..20 grid, widen if a bucket's optimum hits a bound.
    grid = np.exp(np.linspace(math.log(0.05), math.log(20.0), 200))
    losses = np.array([_nll(logits, target, value) for value in grid])
    return float(grid[int(np.argmin(losses))])


def apply_temperature(probabilities, temperature) -> np.ndarray:
    probs = _as_probabilities(probabilities)
    value = float(temperature)
    if not math.isfinite(value) or value <= 0:
        raise ValueError("temperature must be positive and finite")
    logits = np.log(np.clip(probs, 1e-12, 1.0))
    return _softmax(logits / value)


def expected_calibration_error(probabilities, labels, n_bins: int = 10) -> float:
    """Top-1 ECE with equal-mass bins (quantiles of confidence)."""
    probs = _as_probabilities(probabilities)
    target = _as_labels(labels, probs.shape[0], probs.shape[1])
    if not isinstance(n_bins, int) or n_bins < 1:
        raise ValueError("n_bins must be a positive integer")

    confidence = probs.max(axis=1)
    correct = (probs.argmax(axis=1) == target).astype(np.float64)
    order = np.argsort(confidence, kind="mergesort")
    ece = 0.0
    for chunk in np.array_split(order, n_bins):
        if chunk.size:
            ece += chunk.size / target.size * abs(
                correct[chunk].mean() - confidence[chunk].mean()
            )
    return float(ece)


def calibrate(probabilities, labels, n_bins: int = 10) -> CalibrationResult:
    probs = _as_probabilities(probabilities)
    target = _as_labels(labels, probs.shape[0], probs.shape[1])
    temperature = fit_temperature(probs, target)
    calibrated = apply_temperature(probs, temperature)
    ece = expected_calibration_error(calibrated, target, n_bins)
    return CalibrationResult(calibrated, ece, temperature)


def _softmax(logits: np.ndarray) -> np.ndarray:
    shifted = logits - logits.max(axis=1, keepdims=True)
    exponentiated = np.exp(shifted)
    return exponentiated / exponentiated.sum(axis=1, keepdims=True)


def _nll(logits: np.ndarray, labels: np.ndarray, temperature: float) -> float:
    probs = _softmax(logits / temperature)
    true_class = probs[np.arange(labels.size), labels]
    return float(-np.mean(np.log(np.clip(true_class, 1e-12, 1.0))))


def _as_probabilities(values) -> np.ndarray:
    probs = np.asarray(values, dtype=np.float64)
    if probs.ndim != 2 or probs.shape[1] < 2:
        raise ValueError("probabilities must be an (n, k) array with k >= 2")
    if probs.shape[0] == 0:
        raise ValueError("probabilities must not be empty")
    if not np.isfinite(probs).all() or (probs < 0).any():
        raise ValueError("probabilities must be finite and non-negative")
    if not np.allclose(probs.sum(axis=1), 1.0, atol=1e-6):
        raise ValueError("each probability row must sum to 1")
    return probs


def _as_labels(values, n_rows: int, n_classes: int) -> np.ndarray:
    labels = np.asarray(values)
    if labels.ndim != 1 or labels.shape[0] != n_rows:
        raise ValueError("labels must be 1-D with one entry per row")
    if not np.issubdtype(labels.dtype, np.integer):
        raise ValueError("labels must be integer class indices")
    if labels.min() < 0 or labels.max() >= n_classes:
        raise ValueError("labels out of range")
    return labels.astype(np.int64, copy=False)
