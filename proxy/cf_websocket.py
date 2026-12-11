from __future__ import annotations

import time
from typing import Dict, Tuple

CF_TIMEOUT_COOLDOWN = 30.0
_cf_timeout_until: Dict[Tuple[str, bool], float] = {}


def reset_cf_timeouts() -> None:
    _cf_timeout_until.clear()


def cf_tls_in_cooldown(name: str) -> bool:
    retry_at = _cf_timeout_until.get((name, True))
    return retry_at is not None and time.monotonic() < retry_at
