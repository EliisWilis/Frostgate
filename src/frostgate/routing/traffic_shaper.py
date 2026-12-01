"""Bounded timing jitter for provider-bound requests (Module 12).

This adds a small, random delay before an outbound provider call to blur the
sharpest request-timing signal. It deliberately does *not* add model-visible
padding, which would change cost and model behaviour. Jitter is a bounded
mitigation, not traffic-analysis resistance: an observer who samples many
requests can still recover timing patterns.
"""

from __future__ import annotations

import asyncio
import random
from collections.abc import Awaitable, Callable
from typing import Final

MAX_DELAY_MS: Final[int] = 2000

_SYSTEM_RANDOM: Final[random.Random] = random.SystemRandom()


def jitter_delay_ms(
    min_ms: int,
    max_ms: int,
    *,
    rng: random.Random | None = None,
) -> float:
    """Return a delay in milliseconds uniformly within ``[min_ms, max_ms]``.

    Both bounds must be integers in ``[0, MAX_DELAY_MS]`` and ``min_ms <=
    max_ms``. Invalid input raises ``TypeError``/``ValueError`` instead of
    silently disabling the delay.
    """
    for name, value in (("min_ms", min_ms), ("max_ms", max_ms)):
        if type(value) is not int:
            raise TypeError(f"{name} must be an integer")
        if not 0 <= value <= MAX_DELAY_MS:
            raise ValueError(f"{name} must be between 0 and {MAX_DELAY_MS}")
    if min_ms > max_ms:
        raise ValueError("min_ms must not exceed max_ms")
    generator = rng if rng is not None else _SYSTEM_RANDOM
    return float(generator.uniform(min_ms, max_ms))


async def apply_jitter(
    min_ms: int,
    max_ms: int,
    *,
    sleep: Callable[[float], Awaitable[None]] | None = None,
    rng: random.Random | None = None,
) -> float:
    """Sleep for a bounded random delay and return the delay in milliseconds.

    ``sleep`` and ``rng`` are injectable for deterministic tests. A zero delay
    does not call the sleep function.
    """
    delay_ms = jitter_delay_ms(min_ms, max_ms, rng=rng)
    if delay_ms > 0:
        sleeper = sleep if sleep is not None else asyncio.sleep
        await sleeper(delay_ms / 1000.0)
    return delay_ms
