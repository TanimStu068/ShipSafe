import { useCallback, useEffect, useState } from "react";
import { ApiError, getHistory, type History } from "../api";
import {
  Button,
  EmptyBlock,
  ErrorBlock,
  Heading,
  LoadingBlock,
  Panel,
  SCANNER_LABEL,
  SEVERITY_LABEL,
  SEVERITY_ORDER,
  SeverityBadge,
  VerdictBadge,
} from "../components/ui";

type HistoryProps = {
  onOpenScan: (scanId: string) => void;
  /** Repeat a stored public-GitHub scan. */
  onRescan: (scanId: string) => void;
  /** Compare a scan with the one before it. */
  onCompare: (scanId: string, oldId: string) => void;
  onNewScan: () => void;
  onLoggedOut: () => void;
};

/** The History screen: past scans and the problems that keep coming back. */
export function HistoryScreen({
  onOpenScan,
  onRescan,
  onCompare,
  onNewScan,
  onLoggedOut,
}: HistoryProps) {
  const [history, setHistory] = useState<History | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [attempt, setAttempt] = useState(0);

  const load = useCallback(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    getHistory()
      .then((value) => {
        if (!cancelled) {
          setHistory(value);
          setLoading(false);
        }
      })
      .catch((cause: unknown) => {
        if (cancelled) return;
        if (cause instanceof ApiError && cause.status === 401) {
          onLoggedOut();
          return;
        }
        setError(cause instanceof ApiError ? cause.message : "History could not be loaded.");
        setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [onLoggedOut]);

  useEffect(() => load(), [load, attempt]);

  if (loading) return <LoadingBlock label="Loading past scans…" />;
  if (error) {
    return (
      <ErrorBlock
        title="History could not be loaded"
        detail={error}
        onRetry={() => setAttempt((value) => value + 1)}
      />
    );
  }
  if (!history || history.scans.length === 0) {
    return (
      <EmptyBlock
        title="No scans yet"
        detail="Scans you run are listed here, newest first."
        action={<Button onClick={onNewScan}>Run a scan</Button>}
      />
    );
  }

  return (
    <div className="flex flex-col gap-6">
      <header className="flex flex-col gap-2">
        <Heading level={1}>History</Heading>
        <p className="text-[#9FB0CC]">
          {history.scans.length} scan{history.scans.length === 1 ? "" : "s"}, newest first.
        </p>
      </header>

      <Panel className="flex flex-col gap-4">
        <Heading level={2}>Most common problems</Heading>
        {history.most_common_problems.length === 0 ? (
          <p className="text-[#9FB0CC]">No findings have been recorded yet.</p>
        ) : (
          <ul className="flex flex-col gap-3">
            {history.most_common_problems.map((problem) => (
              <li
                key={`${problem.rule}-${problem.severity}`}
                className="flex flex-col gap-1 border-b border-[#22304D] pb-3 last:border-b-0 last:pb-0"
              >
                <span className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={problem.severity} />
                  <span className="text-sm text-[#9FB0CC]">
                    {SCANNER_LABEL[problem.scanner]}
                  </span>
                </span>
                {/* The title comes from the server, which holds ShipSafe's own
                    wording for every rule in one place. */}
                <span className="font-semibold">{problem.title}</span>
                <span className="text-sm text-[#9FB0CC]">
                  {problem.total} finding{problem.total === 1 ? "" : "s"} in {problem.scans}{" "}
                  scan{problem.scans === 1 ? "" : "s"}
                </span>
              </li>
            ))}
          </ul>
        )}
      </Panel>

      <Panel className="flex flex-col gap-4">
        <Heading level={2}>Past scans</Heading>
        <ul className="flex flex-col gap-3">
          {history.scans.map((entry, index) => {
            // The list is newest first, so the scan before this one is next.
            const older = history.scans[index + 1];
            const isGithub = entry.source.startsWith("github:");
            return (
              <li key={entry.id} className="flex flex-col gap-2">
                <button
                  type="button"
                  onClick={() => onOpenScan(entry.id)}
                  className="flex w-full flex-col gap-2 rounded-lg border border-[#22304D] p-4 text-left hover:border-[#4F9CF9]"
                >
                  <span className="flex flex-wrap items-center gap-2">
                    <VerdictBadge verdict={entry.verdict} />
                    <span className="text-sm text-[#9FB0CC]">
                      {formatWhen(entry.created_at)}
                    </span>
                  </span>
                  <span className="break-all text-sm text-[#9FB0CC]">
                    {entry.source === "zip" ? "Uploaded ZIP" : entry.source}
                  </span>
                  <span className="flex flex-wrap gap-3 text-sm">
                    <span>{entry.finding_count} findings</span>
                    {SEVERITY_ORDER.map((severity) =>
                      entry.counts[severity] > 0 ? (
                        <span key={severity}>
                          {entry.counts[severity]} {SEVERITY_LABEL[severity].toLowerCase()}
                        </span>
                      ) : null,
                    )}
                  </span>
                  <span className="text-sm text-[#4F9CF9]">Open report →</span>
                </button>
                <div className="flex flex-wrap items-center gap-2">
                  {older && (
                    <Button variant="quiet" onClick={() => onCompare(entry.id, older.id)}>
                      Compare with the scan before
                    </Button>
                  )}
                  {isGithub ? (
                    <Button variant="quiet" onClick={() => onRescan(entry.id)}>
                      Rescan
                    </Button>
                  ) : (
                    <span className="text-sm text-[#9FB0CC]">
                      Uploaded code is deleted after its scan, so upload the ZIP again to
                      compare.
                    </span>
                  )}
                </div>
              </li>
            );
          })}
        </ul>
      </Panel>

      <div>
        <Button onClick={onNewScan}>New scan</Button>
      </div>
    </div>
  );
}

/** A short, readable time. Falls back to the raw value when it cannot be parsed. */
export function formatWhen(value: string): string {
  const parsed = new Date(value);
  if (Number.isNaN(parsed.getTime())) return value;
  return parsed.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}
