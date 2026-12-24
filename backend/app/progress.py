"""Live scan progress for the Progress screen (blueprint section 6).

``POST /api/scans`` still runs a scan and answers with the finished report. That
is what the API tests and any script use. The Progress screen needs to show the
four scanners ticking off while a scan runs, so a scan can also be started as a
job:

    POST /api/scans/progress          -> {"job_id": ..., "scanners": {...}}
    GET  /api/scans/progress/{job_id} -> the same shape, updated as it runs

The scan itself runs in one background thread inside the same process. Nothing
from the scanned project is kept in a job: a job holds only the scanner names,
their states, and the id of the stored scan once it is written. Uploaded code
lives in the thread's local variables and is released when the thread ends.
"""

from __future__ import annotations

import threading
import time
import uuid
from dataclasses import dataclass, field

# The four scanners of blueprint section 3, in the order they run.
SCANNER_NAMES = ("secrets", "packages", "vulnerabilities", "risky_code")

WAITING = "waiting"
RUNNING = "running"
OK = "ok"
FAILED = "failed"

JOB_RUNNING = "running"
JOB_DONE = "done"
JOB_FAILED = "failed"

MAX_JOBS = 100
JOB_TTL_SECONDS = 30 * 60


@dataclass
class ScanJob:
    job_id: str
    status: str = JOB_RUNNING
    scanners: dict[str, str] = field(
        default_factory=lambda: {name: WAITING for name in SCANNER_NAMES}
    )
    scan_id: str | None = None
    detail: str | None = None
    created_at: float = field(default_factory=time.monotonic)

    def as_dict(self) -> dict[str, object]:
        return {
            "job_id": self.job_id,
            "status": self.status,
            "scanners": dict(self.scanners),
            "scan_id": self.scan_id,
            "detail": self.detail,
        }


class ScanJobStore:
    """Bounded, thread-safe store of scan jobs.

    Jobs are kept for a while so a page that polls late still gets an answer,
    then dropped. The cap stops a long-running server from growing without
    limit.
    """

    def __init__(self, max_jobs: int = MAX_JOBS, ttl_seconds: int = JOB_TTL_SECONDS) -> None:
        self._jobs: dict[str, ScanJob] = {}
        self._lock = threading.Lock()
        self._max_jobs = max_jobs
        self._ttl_seconds = ttl_seconds

    def create(self) -> ScanJob:
        job = ScanJob(job_id=uuid.uuid4().hex)
        with self._lock:
            self._prune()
            self._jobs[job.job_id] = job
        return job

    def get(self, job_id: str) -> ScanJob | None:
        with self._lock:
            return self._jobs.get(job_id)

    def set_scanner(self, job_id: str, name: str, state: str) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None or name not in job.scanners:
                return
            job.scanners[name] = state

    def finish(self, job_id: str, scan_id: str) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return
            job.status = JOB_DONE
            job.scan_id = scan_id

    def fail(self, job_id: str, detail: str) -> None:
        """Record a failure.

        ``detail`` must be ShipSafe's own wording, never text taken from the
        scanned project or from an exception message.
        """
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return
            job.status = JOB_FAILED
            job.detail = detail

    def _prune(self) -> None:
        cutoff = time.monotonic() - self._ttl_seconds
        expired = [
            job_id for job_id, job in self._jobs.items() if job.created_at < cutoff
        ]
        for job_id in expired:
            del self._jobs[job_id]
        while len(self._jobs) >= self._max_jobs:
            oldest = min(self._jobs.values(), key=lambda job: job.created_at)
            del self._jobs[oldest.job_id]
