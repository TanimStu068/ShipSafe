"""Live scan progress for the Progress screen (blueprint section 6).

``POST /api/scans`` still runs a scan and answers with the finished report. That
is what the API tests and any script use. The Progress screen needs to show what
a scan is really doing while it runs, so a scan can also be started as a job:

    POST /api/scans/progress          -> {"job_id": ..., "stages": {...}, ...}
    GET  /api/scans/progress/{job_id} -> the same shape, updated as it runs

Every stage below is reported by the code that is doing the work, at the moment
it starts and the moment it ends. Nothing here is timed, guessed or replayed:
a stage that has not started is ``waiting`` because nothing has started it.

The stages, in order:

1. ``connect``  - checking that the repository can be reached
2. ``fetch``    - cloning it, downloading GitHub's ZIP, or extracting an upload
3. ``read``     - reading the files; the detail is the real file count
4. ``secrets``  - checking for leaked secrets
5. ``packages`` - checking packages
6. ``vulnerabilities`` - looking up known vulnerabilities
7. ``risky_code``      - analysing risky code
8. ``report``   - preparing the report

The scan itself runs in one background thread inside the same process. Nothing
from the scanned project is kept in a job: a job holds only ShipSafe's own
stage names, their states, and the id of the stored scan once it is written.
Uploaded code lives in the thread's local variables and is released when the
thread ends.
"""

from __future__ import annotations

import threading
import time
import uuid
from dataclasses import dataclass, field

# The four scanners of blueprint section 3, in the order they run.
SCANNER_NAMES = ("secrets", "packages", "vulnerabilities", "risky_code")

STAGE_CONNECT = "connect"
STAGE_FETCH = "fetch"
STAGE_READ = "read"
STAGE_SECRETS = "secrets"
STAGE_PACKAGES = "packages"
STAGE_VULNERABILITIES = "vulnerabilities"
STAGE_RISKY_CODE = "risky_code"
STAGE_REPORT = "report"

STAGE_ORDER = (
    STAGE_CONNECT,
    STAGE_FETCH,
    STAGE_READ,
    STAGE_SECRETS,
    STAGE_PACKAGES,
    STAGE_VULNERABILITIES,
    STAGE_RISKY_CODE,
    STAGE_REPORT,
)

# A stage's state. "done" means the step finished, never that the code is fine.
WAITING = "waiting"
RUNNING = "running"
DONE = "done"
FAILED = "failed"

# A scanner's state. "finished" means the scanner ran to the end; it says
# nothing about what it found. "incomplete" means it ran but could not check
# everything it was given.
SCANNER_FINISHED = "finished"
SCANNER_INCOMPLETE = "incomplete"
SCANNER_FAILED = "failed"

JOB_RUNNING = "running"
JOB_DONE = "done"
JOB_FAILED = "failed"

MAX_JOBS = 100
JOB_TTL_SECONDS = 30 * 60


@dataclass
class Stage:
    state: str = WAITING
    detail: str = ""

    def as_dict(self) -> dict[str, str]:
        return {"state": self.state, "detail": self.detail}


@dataclass
class ScanJob:
    job_id: str
    status: str = JOB_RUNNING
    scanners: dict[str, str] = field(
        default_factory=lambda: {name: WAITING for name in SCANNER_NAMES}
    )
    stages: dict[str, Stage] = field(
        default_factory=lambda: {key: Stage() for key in STAGE_ORDER}
    )
    scan_id: str | None = None
    detail: str | None = None
    # ShipSafe's own reason code for a failure, so the screen can offer the
    # right way out. Never text from the scanned project.
    reason: str | None = None
    created_at: float = field(default_factory=time.monotonic)

    def as_dict(self) -> dict[str, object]:
        return {
            "job_id": self.job_id,
            "status": self.status,
            "scanners": dict(self.scanners),
            "stages": {key: stage.as_dict() for key, stage in self.stages.items()},
            "scan_id": self.scan_id,
            "detail": self.detail,
            "reason": self.reason,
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

    def set_stage(self, job_id: str, key: str, state: str, detail: str = "") -> None:
        """Record a stage. An unknown key is ignored, never stored.

        A stage that already failed is never overwritten: once a step has
        failed the job is over, and a later write must not make it look fine.
        """
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None or key not in job.stages:
                return
            current = job.stages[key]
            if current.state == FAILED:
                return
            # A detail already recorded is kept when a later write omits one, so
            # "done" never erases the real file count or the fetch method.
            job.stages[key] = Stage(
                state=state, detail=detail or current.detail
            )

    def finish(self, job_id: str, scan_id: str) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return
            job.status = JOB_DONE
            job.scan_id = scan_id

    def fail(
        self, job_id: str, detail: str, reason: str | None = None, stage: str | None = None
    ) -> None:
        """Record a failure.

        ``detail`` must be ShipSafe's own wording, never text taken from the
        scanned project or from an exception message. ``stage`` names the step
        that failed, so the screen can mark it in red.
        """
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return
            job.status = JOB_FAILED
            job.detail = detail
            job.reason = reason
            if stage is not None and stage in job.stages:
                job.stages[stage] = Stage(state=FAILED, detail=job.stages[stage].detail)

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
