import { useEffect, useRef, useState } from "react";
import {
  ApiError,
  getScan,
  getScanProgress,
  startRescan,
  startScan,
  type ScanJob,
  type ScanReport,
  type Stage,
  type StageKey,
} from "../api";
import {
  Button,
  ErrorBlock,
  Heading,
  Panel,
  SCANNER_ORDER,
  ScannerStateRow,
  StateIcon,
} from "../components/ui";

const POLL_INTERVAL_MS = 400;
const POLL_TIMEOUT_MS = 600_000;

type ProgressProps = {
  /** A fresh scan from Home. Absent when this is a rescan of a stored scan. */
  input?: { url?: string; file?: File };
  /** The stored scan to repeat. Absent for a fresh scan. */
  rescanOf?: string;
  onDone: (scanId: string) => void;
  onCancelled: () => void;
  /** Start the same scan again from Home, with the same input. */
  onRetry: () => void;
  /** Leave for Home with the ZIP upload chosen instead. */
  onUploadInstead: () => void;
  onLoggedOut: () => void;
};

/**
 * The steps of a scan, in the order the server runs them.
 *
 * The wording for the fetch step depends on how the code was fetched, so it is
 * built from the detail the server sends. Nothing here is timed: a step shows
 * as waiting until the server says it started.
 */
const STAGE_ORDER: StageKey[] = [
  "connect",
  "fetch",
  "read",
  "secrets",
  "packages",
  "vulnerabilities",
  "risky_code",
  "report",
];

/** What the server's detail values mean for the fetch step. */
function fetchLabel(detail: string): string {
  if (detail === "zip") return "Downloading ZIP";
  if (detail === "upload") return "Extracting your ZIP";
  return "Cloning repository";
}

function stageLabel(key: StageKey, stage: Stage): string {
  switch (key) {
    case "connect":
      return "Connecting to repository";
    case "fetch":
      return fetchLabel(stage.detail);
    case "read":
      return stage.detail ? `Reading files (${stage.detail} found)` : "Reading files";
    case "secrets":
      return "Checking for leaked secrets";
    case "packages":
      return "Checking packages";
    case "vulnerabilities":
      return "Looking up known vulnerabilities";
    case "risky_code":
      return "Analyzing risky code";
    case "report":
      return "Preparing your report";
  }
}

const EMPTY_STAGES: Record<StageKey, Stage> = {
  connect: { state: "waiting", detail: "" },
  fetch: { state: "waiting", detail: "" },
  read: { state: "waiting", detail: "" },
  secrets: { state: "waiting", detail: "" },
  packages: { state: "waiting", detail: "" },
  vulnerabilities: { state: "waiting", detail: "" },
  risky_code: { state: "waiting", detail: "" },
  report: { state: "waiting", detail: "" },
};

/**
 * The Progress screen: the real steps of a scan as the server reports them.
 *
 * The scan runs on the server. This screen only starts it and follows the job,
 * so closing the tab does not stop the scan and reloading does not lose it.
 * Every step and every count shown here comes from the server; this screen
 * adds no timer, no delay and no step of its own.
 */
export function ProgressScreen({
  input,
  rescanOf,
  onDone,
  onCancelled,
  onRetry,
  onUploadInstead,
  onLoggedOut,
}: ProgressProps) {
  const [job, setJob] = useState<ScanJob | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [timedOut, setTimedOut] = useState(false);
  const startedRef = useRef(false);
  const doneRef = useRef(false);

  useEffect(() => {
    if (startedRef.current) return;
    startedRef.current = true;

    let cancelled = false;
    let timer: number | undefined;
    const startedAt = Date.now();

    async function poll(jobId: string) {
      if (cancelled) return;
      if (Date.now() - startedAt > POLL_TIMEOUT_MS) {
        setTimedOut(true);
        return;
      }
      let current: ScanJob;
      try {
        current = await getScanProgress(jobId);
      } catch (cause) {
        if (cancelled) return;
        if (cause instanceof ApiError && cause.status === 401) {
          onLoggedOut();
          return;
        }
        setError(cause instanceof ApiError ? cause.message : "The scan could not be followed.");
        return;
      }
      if (cancelled) return;
      setJob(current);
      if (current.status === "done" && current.scan_id) {
        doneRef.current = true;
        onDone(current.scan_id);
        return;
      }
      if (current.status === "failed") {
        setError(current.detail ?? "The scan could not be completed.");
        return;
      }
      timer = window.setTimeout(() => void poll(jobId), POLL_INTERVAL_MS);
    }

    async function begin() {
      try {
        // A rescan repeats the stored repository; a fresh scan sends the input.
        const started = rescanOf
          ? await startRescan(rescanOf)
          : await startScan(input ?? {});
        if (cancelled) return;
        setJob(started);
        timer = window.setTimeout(() => void poll(started.job_id), POLL_INTERVAL_MS);
      } catch (cause) {
        if (cancelled) return;
        if (cause instanceof ApiError && cause.status === 401) {
          onLoggedOut();
          return;
        }
        setError(cause instanceof ApiError ? cause.message : "The scan could not be started.");
      }
    }

    void begin();

    return () => {
      cancelled = true;
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [input, rescanOf, onDone, onLoggedOut]);

  if (error) {
    return (
      <ScanFailed
        detail={error}
        // A failed clone is worth retrying and worth replacing with a ZIP.
        // A failure inside a running scan is not a clone problem, so the ZIP
        // route would not help.
        canUploadInstead={job === null || isIntakeFailure(job.reason)}
        onRetry={onRetry}
        onUploadInstead={onUploadInstead}
        onBack={onCancelled}
      />
    );
  }

  if (timedOut) {
    return (
      <ErrorBlock
        title="The scan is taking longer than expected"
        detail="ShipSafe stopped following this scan. The scan may still finish on the server; check History."
        onRetry={onCancelled}
        retryLabel="Back to Home"
      />
    );
  }

  const stages = job?.stages ?? EMPTY_STAGES;
  const finished = STAGE_ORDER.filter((key) => stages[key]?.state === "done").length;
  // The bar is the share of steps that have actually finished. It is a real
  // measurement, not an animation on a timer.
  const progress = Math.round((finished / STAGE_ORDER.length) * 100);
  const scanning = job === null || job.status === "running";

  return (
    <Panel className="flex flex-col gap-5">
      <div className="flex flex-wrap items-center gap-4">
        <Radar active={scanning} />
        <div className="flex min-w-0 flex-1 flex-col gap-2">
          <Heading level={1}>Scanning</Heading>
          <p className="text-[#9FB0CC]" role="status" aria-live="polite">
            {job
              ? rescanOf
                ? "ShipSafe is scanning the same repository again. Nothing is installed or run."
                : "ShipSafe is checking the code. Nothing is installed or run."
              : "Starting the scan…"}
          </p>
        </div>
      </div>

      <div className="flex flex-col gap-2">
        <div
          className="h-2 w-full overflow-hidden rounded-full bg-[#22304D]"
          role="progressbar"
          aria-label="Scan progress"
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={progress}
        >
          <div
            className="h-full rounded-full bg-[#4F9CF9] transition-[width] duration-500 ease-out"
            style={{ width: `${progress}%` }}
          />
        </div>
        <p className="text-sm text-[#9FB0CC]">
          {finished} of {STAGE_ORDER.length} steps finished
        </p>
      </div>

      <ol aria-label="Scan steps" className="flex flex-col">
        {STAGE_ORDER.map((key) => (
          <StageRow key={key} label={stageLabel(key, stages[key] ?? EMPTY_STAGES[key])} stage={stages[key] ?? EMPTY_STAGES[key]} />
        ))}
      </ol>

      <div className="flex flex-col">
        <Heading level={2}>Scanners</Heading>
        <ul aria-label="Scanner progress" className="flex flex-col">
          {SCANNER_ORDER.map((scanner) => (
            <ScannerStateRow
              key={scanner}
              scanner={scanner}
              state={job?.scanners[scanner] ?? "waiting"}
            />
          ))}
        </ul>
      </div>

      <div className="flex flex-wrap gap-3">
        <Button variant="quiet" onClick={onCancelled}>
          Stop watching
        </Button>
      </div>
    </Panel>
  );
}

/** One step: a tick when done, a spinner while running, red when it failed. */
function StageRow({ label, stage }: { label: string; stage: Stage }) {
  const state = stage.state;
  const view =
    state === "done"
      ? { icon: "✓", colour: "#46C08A", word: "Done" }
      : state === "running"
        ? { icon: "◌", colour: "#4F9CF9", word: "Running" }
        : state === "failed"
          ? { icon: "✕", colour: "#F0616D", word: "Failed" }
          : { icon: "·", colour: "#9FB0CC", word: "Waiting" };
  return (
    <li className="flex flex-wrap items-center justify-between gap-2 border-b border-[#22304D] py-3 last:border-b-0">
      <span className={state === "waiting" ? "text-[#9FB0CC]" : undefined}>{label}</span>
      <span className="font-semibold" style={{ color: view.colour }}>
        <StateIcon icon={view.icon} spinning={state === "running"} />
        {view.word}
      </span>
    </li>
  );
}

/**
 * A shield with a sweeping radar line, drawn in SVG.
 *
 * It only moves while a scan is running: the animation is stopped the moment
 * the scan ends or fails, and it never runs for a reader who asked for reduced
 * motion.
 */
function Radar({ active }: { active: boolean }) {
  return (
    <svg
      viewBox="0 0 96 96"
      className="h-20 w-20 shrink-0 sm:h-24 sm:w-24"
      role="img"
      aria-label={active ? "Scan in progress" : "Scan finished"}
    >
      <path
        d="M48 6 82 20v26c0 22-14 36-34 44C28 82 14 68 14 46V20z"
        fill="#0B1220"
        stroke="#22304D"
        strokeWidth="3"
      />
      <circle cx="48" cy="46" r="24" fill="none" stroke="#22304D" strokeWidth="2" />
      <circle cx="48" cy="46" r="14" fill="none" stroke="#22304D" strokeWidth="2" />
      {active && (
        <g className="ss-sweep">
          <path
            d="M48 46 48 22A24 24 0 0 1 68 34z"
            fill="#4F9CF9"
            fillOpacity="0.28"
          />
          <line
            x1="48"
            y1="46"
            x2="48"
            y2="22"
            stroke="#4F9CF9"
            strokeWidth="2"
            strokeLinecap="round"
          />
        </g>
      )}
      <circle
        cx="48"
        cy="46"
        r="4"
        fill={active ? "#4F9CF9" : "#46C08A"}
        className={active ? "ss-pulse" : undefined}
      />
    </svg>
  );
}

/** True when the failure happened while reaching, cloning or reading the code. */
function isIntakeFailure(reason: string | null): boolean {
  if (!reason) return false;
  return [
    "repo_not_found",
    "clone_timeout",
    "clone_failed",
    "network_failed",
    "too_large",
    "too_many_files",
    "intake_failed",
  ].includes(reason);
}

/** A failed scan, with the two ways out the reader needs. */
function ScanFailed({
  detail,
  canUploadInstead,
  onRetry,
  onUploadInstead,
  onBack,
}: {
  detail: string;
  canUploadInstead: boolean;
  onRetry: () => void;
  onUploadInstead: () => void;
  onBack: () => void;
}) {
  return (
    <Panel className="flex flex-col gap-4">
      <Heading level={1}>The scan did not finish</Heading>
      <p role="alert" className="text-[#F0616D]">
        {detail}
      </p>
      <div className="flex flex-wrap gap-3">
        <Button onClick={onRetry}>Retry</Button>
        {canUploadInstead && (
          <Button variant="quiet" onClick={onUploadInstead}>
            Upload ZIP instead
          </Button>
        )}
        <Button variant="quiet" onClick={onBack}>
          Back to Home
        </Button>
      </div>
    </Panel>
  );
}

/** Used by the Report screen when it is still fetching a finished scan. */
export function useScanReport(scanId: string | null) {
  const [report, setReport] = useState<ScanReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(scanId !== null);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    if (scanId === null) {
      setReport(null);
      setLoading(false);
      return;
    }
    let cancelled = false;
    setLoading(true);
    setError(null);
    getScan(scanId)
      .then((value) => {
        if (!cancelled) {
          setReport(value);
          setLoading(false);
        }
      })
      .catch((cause: unknown) => {
        if (cancelled) return;
        setError(cause instanceof ApiError ? cause.message : "The report could not be loaded.");
        setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [scanId, attempt]);

  return {
    report,
    error,
    loading,
    retry: () => setAttempt((value) => value + 1),
  };
}
