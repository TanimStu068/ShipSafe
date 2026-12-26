import { useCallback, useEffect, useState } from "react";
import { ApiError, getHistory, type History } from "../api";
import {
  Button,
  EmptyBlock,
  ErrorBlock,
  Heading,
  Icon,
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
        <h1 className="ss-h1">History</h1>
        <p className="ss-body-2">
          {history.scans.length} scan{history.scans.length === 1 ? "" : "s"}, newest first.
        </p>
      </header>

      <Panel className="flex flex-col gap-4">
        <Heading level={2}>Most common problems</Heading>
        {history.most_common_problems.length === 0 ? (
          <p className="ss-body-2">No findings have been recorded yet.</p>
        ) : (
          <ul className="ss-list">
            {history.most_common_problems.map((problem) => (
              <li
                key={`${problem.rule}-${problem.severity}`}
                className="ss-panel-2 flex flex-col gap-1"
              >
                <span className="ss-row">
                  <SeverityBadge severity={problem.severity} />
                  <span className="ss-help">{SCANNER_LABEL[problem.scanner]}</span>
                </span>
                {/* The title comes from the server, which holds ShipSafe's own
                    wording for every rule in one place. */}
                <span style={{ fontWeight: 600 }}>{problem.title}</span>
                <span className="ss-help">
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
        <ul className="ss-list">
          {history.scans.map((entry, index) => {
            // The list is newest first, so the scan before this one is next.
            const older = history.scans[index + 1];
            const isGithub = entry.source.startsWith("github:");
            return (
              <li key={entry.id} className="flex flex-col gap-2">
                <button
                  type="button"
                  onClick={() => onOpenScan(entry.id)}
                  className="ss-finding-row"
                >
                  <span className="ss-row">
                    <VerdictBadge verdict={entry.verdict} />
                    <span className="ss-help">{formatWhen(entry.created_at)}</span>
                  </span>
                  <span className="ss-mono break-all">
                    {entry.source === "zip" ? "Uploaded ZIP" : entry.source}
                  </span>
                  <span className="ss-row" style={{ fontSize: "var(--ss-text-sm)" }}>
                    <span>{entry.finding_count} findings</span>
                    {SEVERITY_ORDER.map((severity) =>
                      entry.counts[severity] > 0 ? (
                        <span key={severity} className="ss-muted">
                          {entry.counts[severity]} {SEVERITY_LABEL[severity].toLowerCase()}
                        </span>
                      ) : null,
                    )}
                  </span>
                  <span
                    className="ss-row"
                    style={{ color: "var(--ss-accent)", fontSize: "var(--ss-text-sm)" }}
                  >
                    Open report
                    <Icon name="arrow-right" />
                  </span>
                </button>
                <div className="ss-row">
                  {older && (
                    <Button variant="quiet" size="sm" onClick={() => onCompare(entry.id, older.id)}>
                      Compare with the scan before
                    </Button>
                  )}
                  {isGithub ? (
                    <Button variant="quiet" size="sm" onClick={() => onRescan(entry.id)}>
                      Rescan
                    </Button>
                  ) : (
                    <span className="ss-help">
                      An uploaded ZIP cannot be fetched again, so upload it again to compare.
                    </span>
                  )}
                </div>
              </li>
            );
          })}
        </ul>
      </Panel>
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
