import { useCallback, useEffect, useState } from "react";
import { ApiError, compareScans, type Comparison } from "../api";
import { Button, Heading, Panel, SeverityBadge } from "./ui";

/**
 * "What changed since your first scan": the improvement a rescan proved.
 *
 * This only appears on a report that came from scanning the held copy again
 * with proven fixes applied, so its parent is the scan the reader started
 * with. The comparison is the server's, and it is deliberately strict: a
 * finding counts as fixed only when the newer scan really looked where it was.
 * Anything else that disappeared is listed separately with the reason, so a
 * skipped file or a failed scanner is never read as a fix.
 */
export function ImprovedPanel({
  scanId,
  parentScanId,
  onCompare,
  onLoggedOut,
}: {
  scanId: string;
  parentScanId: string;
  onCompare: (scanId: string, oldId: string) => void;
  onLoggedOut: () => void;
}) {
  const [comparison, setComparison] = useState<Comparison | null>(null);
  const [failed, setFailed] = useState<string | null>(null);

  const load = useCallback(() => {
    let cancelled = false;
    compareScans(scanId, parentScanId)
      .then((value) => {
        if (!cancelled) {
          setComparison(value);
          setFailed(null);
        }
      })
      .catch((cause: unknown) => {
        if (cancelled) return;
        if (cause instanceof ApiError && cause.status === 401) {
          onLoggedOut();
          return;
        }
        setFailed(
          cause instanceof ApiError
            ? cause.message
            : "The two scans could not be compared.",
        );
      });
    return () => {
      cancelled = true;
    };
  }, [scanId, parentScanId, onLoggedOut]);

  useEffect(() => load(), [load]);

  if (failed) return <p className="ss-help">{failed}</p>;
  if (!comparison) return null;

  const { fixed, remaining, new: added, not_confirmed_fixed: unconfirmed } = comparison.counts;
  const headline =
    fixed > 0
      ? `Your project improved: ${fixed} finding${fixed === 1 ? "" : "s"} fixed since your first scan.`
      : "Nothing was confirmed fixed since your first scan.";

  return (
    <Panel className="flex flex-col gap-4">
      <Heading level={2}>Since your first scan</Heading>
      <p className="ss-body-2">{headline}</p>
      <dl className="ss-grid">
        <Tile label="Fixed" value={fixed} tone={fixed > 0 ? "green" : undefined} />
        <Tile label="Remaining" value={remaining} />
        <Tile label="New" value={added} tone={added > 0 ? "red" : undefined} />
        <Tile label="Not confirmed fixed" value={unconfirmed} />
      </dl>
      {comparison.fixed.length > 0 && (
        <ul aria-label="Fixed since the first scan" className="ss-list">
          {comparison.fixed.slice(0, 10).map((item, index) => (
            <li key={`${item.fingerprint}-${index}`} className="ss-row" style={{ gap: "var(--ss-2)" }}>
              <SeverityBadge severity={item.severity} />
              <span style={{ fontWeight: 600 }}>{item.rule}</span>
              <span className="ss-mono break-all ss-muted">
                {item.file} · line {item.line}
              </span>
            </li>
          ))}
        </ul>
      )}
      {comparison.notes.length > 0 && (
        <ul className="ss-bullets">
          {comparison.notes.map((note) => (
            <li key={note}>{note}</li>
          ))}
        </ul>
      )}
      <div className="ss-row">
        <Button variant="quiet" onClick={() => onCompare(scanId, parentScanId)}>
          See the full comparison
        </Button>
      </div>
    </Panel>
  );
}

function Tile({
  label,
  value,
  tone,
}: {
  label: string;
  value: number;
  tone?: "green" | "red";
}) {
  const colour =
    tone === "green" ? "var(--ss-green)" : tone === "red" ? "var(--ss-red)" : undefined;
  return (
    <div className="ss-panel-2 flex flex-col gap-1">
      <dt className="ss-body-2">{label}</dt>
      <dd className="ss-stat" style={colour ? { color: colour } : undefined}>
        {value}
      </dd>
    </div>
  );
}
