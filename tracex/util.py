"""Small shared helpers."""
from __future__ import annotations

import dataclasses
import datetime as dt
import math
from typing import Any, Optional


def to_jsonable(o: Any) -> Any:
    """Recursively convert dataclasses / datetimes / sets into JSON-safe values."""
    if dataclasses.is_dataclass(o) and not isinstance(o, type):
        return {f.name: to_jsonable(getattr(o, f.name)) for f in dataclasses.fields(o)}
    if isinstance(o, dict):
        return {str(k): to_jsonable(v) for k, v in o.items()}
    if isinstance(o, (set, frozenset)):
        return [to_jsonable(v) for v in sorted(o, key=str)]
    if isinstance(o, (list, tuple)):
        return [to_jsonable(v) for v in o]
    if isinstance(o, dt.datetime):
        return iso(o)
    if isinstance(o, float) and (math.isnan(o) or math.isinf(o)):
        return None
    return o


def iso(t: Optional[dt.datetime]) -> Optional[str]:
    """ISO-8601 in UTC with a trailing Z."""
    if t is None:
        return None
    t = t.astimezone(dt.timezone.utc)
    s = t.strftime("%Y-%m-%dT%H:%M:%S")
    if t.microsecond:
        s += "." + f"{t.microsecond:06d}"
    return s + "Z"


def epoch(t: dt.datetime) -> float:
    return t.timestamp()


def clamp(x: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return max(lo, min(hi, x))


def combine_noisy_or(components: dict) -> float:
    """Combine independent evidence weights: 1 - prod(1 - w). Interpretable, monotone, bounded."""
    p = 1.0
    for w in components.values():
        p *= (1.0 - clamp(float(w)))
    return round(1.0 - p, 3)
