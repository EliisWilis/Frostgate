"""Small in-memory availability helper for already-configured providers.

This module only records results supplied by the caller. It never probes a
provider, reads credentials, handles request payloads, or writes logs. An
unseen provider is considered unavailable until a successful status result has
been recorded. A later unsuccessful result makes it unavailable again.

Use :class:`ProviderRadar` when state must be scoped to one application. The
module-level functions remain as a compatibility facade over a default radar.
"""

from __future__ import annotations

import math
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass, field

_MAX_TRACKED_PROVIDERS = 128
_MAX_PROVIDER_NAME_LENGTH = 256
_EWMA_ALPHA = 0.25


@dataclass(slots=True)
class _ProviderState:
    """Minimal state derived from caller-supplied status and latency values."""

    available: bool
    latency_ewma_ms: float
    updated_ns: int


def _valid_provider(provider: object) -> bool:
    """Return whether a provider identifier is safe to retain in bounded state."""
    return (
        isinstance(provider, str) and bool(provider) and len(provider) <= _MAX_PROVIDER_NAME_LENGTH
    )


@dataclass(slots=True)
class ProviderRadar:
    """Thread-safe, bounded provider observations owned by one app or caller."""

    _states: dict[str, _ProviderState] = field(default_factory=dict, init=False, repr=False)
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)

    def record_result(self, provider: str, status_code: int, latency_ms: float) -> bool:
        """Record one caller-observed result, rejecting invalid values."""
        if not _valid_provider(provider):
            return False
        if isinstance(status_code, bool) or not isinstance(status_code, int):
            return False
        if not 100 <= status_code <= 599:
            return False
        if isinstance(latency_ms, bool) or not isinstance(latency_ms, (int, float)):
            return False
        try:
            latency = float(latency_ms)
        except (OverflowError, ValueError):
            return False
        if not math.isfinite(latency) or latency < 0:
            return False

        now_ns = time.monotonic_ns()
        is_available = 200 <= status_code < 300
        with self._lock:
            previous = self._states.get(provider)
            if previous is None:
                if len(self._states) >= _MAX_TRACKED_PROVIDERS:
                    oldest = min(self._states, key=lambda name: self._states[name].updated_ns)
                    del self._states[oldest]
                smoothed_latency = latency
            else:
                smoothed_latency = (
                    _EWMA_ALPHA * latency + (1.0 - _EWMA_ALPHA) * previous.latency_ewma_ms
                )
            self._states[provider] = _ProviderState(
                available=is_available,
                latency_ewma_ms=smoothed_latency,
                updated_ns=now_ns,
            )
        return True

    def choose_available(self, providers: Sequence[str]) -> str | None:
        """Choose the available configured provider with the lowest EWMA latency."""
        if isinstance(providers, (str, bytes)):
            return None

        with self._lock:
            best_provider: str | None = None
            best_latency = math.inf
            seen: set[str] = set()
            for provider in providers:
                if not _valid_provider(provider) or provider in seen:
                    continue
                seen.add(provider)
                state = self._states.get(provider)
                if state is None or not state.available:
                    continue
                if state.latency_ewma_ms < best_latency:
                    best_provider = provider
                    best_latency = state.latency_ewma_ms
            return best_provider

    def observed_providers(self) -> tuple[tuple[str, bool, float], ...]:
        """Return a stable, read-only snapshot of this radar's observations."""
        with self._lock:
            return tuple(
                (name, state.available, state.latency_ewma_ms)
                for name, state in sorted(self._states.items())
            )

    def clear(self) -> None:
        """Clear only this radar's state."""
        with self._lock:
            self._states.clear()


_default_radar = ProviderRadar()


def record_result(provider: str, status_code: int, latency_ms: float) -> bool:
    """Compatibility facade for the process-default radar."""
    return _default_radar.record_result(provider, status_code, latency_ms)


def choose_available(providers: Sequence[str]) -> str | None:
    """Compatibility facade for the process-default radar."""
    return _default_radar.choose_available(providers)


def observed_providers() -> tuple[tuple[str, bool, float], ...]:
    """Compatibility facade for the process-default radar."""
    return _default_radar.observed_providers()
