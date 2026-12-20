from __future__ import annotations

import asyncio

from app.config import settings


class FileScanConcurrencyLimitExceeded(RuntimeError):
    pass


_file_scan_semaphore = asyncio.Semaphore(settings.file_scan_max_concurrency)


async def acquire_file_scan_slot() -> None:
    if _file_scan_semaphore.locked():
        raise FileScanConcurrencyLimitExceeded
    await _file_scan_semaphore.acquire()


def release_file_scan_slot() -> None:
    _file_scan_semaphore.release()
