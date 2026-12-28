"""Low-Level Keystroke Injection Shield & Velocity Rate-Limiter.

Monitors real-time keystroke timing statistics to detect and mitigate
superhuman typing velocity and automated BadUSB / Rubber Ducky injection attacks.

Heuristics:
- Keystrokes Per Minute (KPM): Human peak typing rarely exceeds 600-800 KPM (120-160 WPM).
  BadUSB attacks typically clock at 2,000 - 8,000+ KPM.
- Inter-keystroke Timing Jitter (Variance): Microcontroller firmware loops inject keystrokes
  with near-zero millisecond variance (e.g. constant 8.0ms +/- 0.5ms delay), whereas human
  typing exhibits high variance (60ms - 250ms).
"""
from __future__ import annotations

import statistics
import time
from dataclasses import dataclass, field
from typing import Callable, Optional

from .logging_setup import get_logger

log = get_logger()


@dataclass
class KeystrokeMetrics:
    total_keys: int
    duration_sec: float
    current_kpm: float
    timing_variance_ms: float  # standard deviation (stdev) of inter-keystroke intervals in ms
    is_superhuman: bool
    is_robotic_variance: bool
    is_injection_attack: bool
    cv: float = 0.0
    is_paced_injection: bool = False


class KeystrokeShield:
    """Evaluates keystroke arrival intervals to identify synthetic input injections."""

    def __init__(
        self,
        kpm_threshold: float = 900.0,
        variance_min_ms: float = 3.0,
        cv_threshold: float = 0.15,
        alert_cooldown_sec: float = 15.0,
        sample_window: int = 25,
        on_injection_detected: Optional[Callable[[KeystrokeMetrics], None]] = None,
    ) -> None:
        self.kpm_threshold = kpm_threshold
        self.variance_min_ms = variance_min_ms
        self.cv_threshold = cv_threshold
        self.alert_cooldown_sec = alert_cooldown_sec
        self.sample_window = sample_window
        self.on_injection_detected = on_injection_detected

        self._timestamps: list[float] = []
        self._inter_key_intervals_ms: list[float] = []
        self._is_active = True
        self._last_alert_time: float = 0.0

    def register_keystroke(self, custom_time: Optional[float] = None) -> KeystrokeMetrics:
        """Register a single keypress timestamp and recalculate telemetry."""
        now = custom_time if custom_time is not None else time.time()
        self._timestamps.append(now)

        if len(self._timestamps) > 1:
            interval_ms = (now - self._timestamps[-2]) * 1000.0
            self._inter_key_intervals_ms.append(interval_ms)

        # Slide window
        if len(self._timestamps) > self.sample_window:
            self._timestamps.pop(0)
        if len(self._inter_key_intervals_ms) > self.sample_window:
            self._inter_key_intervals_ms.pop(0)

        metrics = self.compute_metrics()
        if metrics.is_injection_attack and self.on_injection_detected:
            if (now - self._last_alert_time) >= self.alert_cooldown_sec:
                self._last_alert_time = now
                try:
                    self.on_injection_detected(metrics)
                except Exception as exc:
                    log.warning("KeystrokeShield callback error: %s", exc)

        return metrics

    def compute_metrics(self) -> KeystrokeMetrics:
        """Computes current burst KPM and timing jitter."""
        if len(self._timestamps) < 4:
            return KeystrokeMetrics(
                total_keys=len(self._timestamps),
                duration_sec=0.0,
                current_kpm=0.0,
                timing_variance_ms=0.0,
                is_superhuman=False,
                is_robotic_variance=False,
                is_injection_attack=False,
            )

        total_keys = len(self._timestamps)
        duration = max(self._timestamps[-1] - self._timestamps[0], 0.001)
        kpm = (total_keys / (duration / 60.0))

        # Calculate stdev and Coefficient of Variation (CV = stdev / mean) of intervals
        if len(self._inter_key_intervals_ms) >= 3:
            stdev_ms = statistics.stdev(self._inter_key_intervals_ms)
        else:
            stdev_ms = 50.0

        is_superhuman = kpm >= self.kpm_threshold
        avg_interval = sum(self._inter_key_intervals_ms) / len(self._inter_key_intervals_ms)
        is_robotic = (avg_interval < 25.0 and stdev_ms < self.variance_min_ms)
        cv = (stdev_ms / avg_interval) if avg_interval > 0 else 0.0
        # DOI 10.1109/SPIN52536.2021.9566083: throttled/paced scripted injection
        is_paced = (
            len(self._inter_key_intervals_ms) >= 12
            and cv < self.cv_threshold
            and avg_interval <= 350.0
        )

        is_injection = is_superhuman or is_robotic or is_paced

        return KeystrokeMetrics(
            total_keys=total_keys,
            duration_sec=round(duration, 3),
            current_kpm=round(kpm, 1),
            timing_variance_ms=round(stdev_ms, 2),
            is_superhuman=is_superhuman,
            is_robotic_variance=is_robotic,
            is_injection_attack=is_injection,
            cv=round(cv, 4),
            is_paced_injection=is_paced,
        )

    def simulate_attack_stream(self, char_count: int = 50, fixed_delay_ms: float = 10.0) -> list[KeystrokeMetrics]:
        """Simulates a BadUSB keystroke injection stream for testing and telemetry calibration."""
        sim_time = time.time()
        results: list[KeystrokeMetrics] = []
        for _ in range(char_count):
            m = self.register_keystroke(custom_time=sim_time)
            results.append(m)
            sim_time += (fixed_delay_ms / 1000.0)
        return results
