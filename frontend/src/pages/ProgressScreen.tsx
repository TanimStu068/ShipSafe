import { useEffect, useRef, useState } from "react";
import {
  ApiError,
  getScan,
  getScanProgress,
  startRescan,
  startScan,
  type ScanJob,
  type ScanReport,
} from "../api";
import { Button, ErrorBlock, Heading, Panel, SCANNER_ORDER, ScannerStateRow } from "../components/ui";

const POLL_INTERVAL_MS = 400;
const POLL_TIMEOUT_MS = 120_000;

type ProgressProps = {
  /** A fresh scan from Home. Absent when this is a rescan of a stored scan. */
  input?: { url?: string; file?: File };
  /** The stored scan to repeat. Absent for a fresh scan. */
  rescanOf?: string;
  onDone: (scanId: string) => void;
  onCancelled: () => void;
  onLoggedOut: () => void;
};

/**
 * The Progress screen: the four scanners ticking off while a scan runs.
 *
 * The scan runs on the server. This screen only starts it and follows the job,
 * so closing the tab does not stop the scan and reloading does not lose it.
 */
export function ProgressScreen({
  input,
  rescanOf,
  onDone,
  onCancelled,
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
      <ErrorBlock
        title="The scan did not finish"
        detail={error}
        onRetry={onCancelled}
        retryLabel="Back to Home"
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

  return (
    <Panel className="flex flex-col gap-5">
      <Heading level={1}>Scanning</Heading>
      <p className="text-[#9FB0CC]" role="status" aria-live="polite">
        {job
          ? rescanOf
            ? "ShipSafe is scanning the same repository again. Nothing is installed or run."
            : "ShipSafe is checking the code. Nothing is installed or run."
          : "Starting the scan…"}
      </p>

      <ul aria-label="Scanner progress" className="flex flex-col">
        {SCANNER_ORDER.map((scanner) => (
          <ScannerStateRow
            key={scanner}
            scanner={scanner}
            state={job?.scanners[scanner] ?? "waiting"}
          />
        ))}
      </ul>

      <div className="flex flex-wrap gap-3">
        <Button variant="quiet" onClick={onCancelled}>
          Stop watching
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
