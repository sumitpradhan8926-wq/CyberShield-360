from __future__ import annotations

import threading
import time
from collections import defaultdict, deque

WEBSITE_SCAN_RATE_LIMIT = 10
WEBSITE_SCAN_RATE_WINDOW_SECONDS = 60
WEBSITE_SCAN_MAX_CONCURRENCY = 4

_rate_lock = threading.Lock()
_user_requests: dict[int, deque[float]] = defaultdict(deque)
_scan_slots = threading.BoundedSemaphore(WEBSITE_SCAN_MAX_CONCURRENCY)


class WebsiteScanRateLimitExceeded(Exception):
    def __init__(self, retry_after: int):
        self.retry_after = retry_after
        super().__init__("Website scan rate limit exceeded. Try again later.")


class WebsiteScanConcurrencyLimitExceeded(Exception):
    pass


def enforce_website_scan_rate_limit(user_id: int) -> None:
    now = time.monotonic()
    cutoff = now - WEBSITE_SCAN_RATE_WINDOW_SECONDS
    with _rate_lock:
        requests = _user_requests[user_id]
        while requests and requests[0] <= cutoff:
            requests.popleft()
        if len(requests) >= WEBSITE_SCAN_RATE_LIMIT:
            retry_after = max(
                1,
                int(requests[0] + WEBSITE_SCAN_RATE_WINDOW_SECONDS - now + 0.999),
            )
            raise WebsiteScanRateLimitExceeded(retry_after)
        requests.append(now)


def acquire_website_scan_slot() -> None:
    if not _scan_slots.acquire(blocking=False):
        raise WebsiteScanConcurrencyLimitExceeded(
            "The website scanner is at capacity. Try again shortly."
        )


def release_website_scan_slot() -> None:
    _scan_slots.release()
