import { useCallback, useEffect, useState } from "react";
import { ApiError, compareScans, type ComparedFinding, type Comparison } from "../api";
import {
  Button,
  EmptyBlock,
  ErrorBlock,
  Heading,
  LoadingBlock,
  Panel,
  SCANNER_LABEL,
  ScannerBadge,
  SeverityBadge,
  VerdictBadge,
} from "../components/ui";

type CompareProps = {
  scanId: string;
  oldId: string;
  onBackToReport: (scanId: string) => void;
  onNewScan: () => void;
  onLoggedOut: () => void;
};

/**
 * The Compare screen: what was fixed, what remains, what is new, and what
 * ShipSafe cannot confirm was fixed.
 *
 * The comparison holds no snippet, so nothing from the scanned code is rendered
 * here. A finding is only listed as fixed when the newer scan really looked
 * where it was; anything else that disappeared is listed separately with the
 * reason, so a skipped file or a failed scanner is never read as a fix.
 */
export function CompareScreen({
  scanId,
  oldId,
  onBackToReport,
  onNewScan,
  onLoggedOut,
}: CompareProps) {
  const [comparison, setComparison] = useState<Comparison | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [attempt, setAttempt] = useState(0);

  const load = useCallback(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    compareScans(scanId, oldId)
      .then((value) => {
        if (!cancelled) {
          setComparison(value);
          setLoading(false);
        }
      })
      .catch((cause: unknown) => {
        if (cancelled) return;
        if (cause instanceof ApiError && cause.status === 401) {
          onLoggedOut();
          return;
        }
        setError(
          cause instanceof ApiError ? cause.message : "The comparison could not be loaded.",
        );
        setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [scanId, oldId, onLoggedOut]);

  useEffect(() => load(), [load, attempt]);

  if (loading) return <LoadingBlock label="Comparing the two scans…" />;
  if (error) {
    return (
      <ErrorBlock
        title="The comparison could not be loaded"
        detail={error}
        onRetry={() => setAttempt((value) => value + 1)}
      />
    );
  }
  if (!comparison) {
    return (
      <EmptyBlock
        title="No comparison"
        detail="These two scans could not be compared."
        action={<Button onClick={onNewScan}>New scan</Button>}
      />
    );
  }

  return (
    <div className="flex flex-col gap-6">
      <header className="flex flex-col gap-2">
        <h1 className="ss-h1">Comparison</h1>
        <p className="ss-body-2">
          The newer scan is compared with the earlier one. A finding counts as fixed
          only when the newer scan looked where it was.
        </p>
      </header>

      <Panel className="flex flex-col gap-4">
        <div className="ss-grid-2">
          <div className="ss-panel-2 flex flex-col gap-2">
            <span className="ss-eyebrow">Earlier</span>
            <VerdictBadge verdict={comparison.old_verdict} />
          </div>
          <div className="ss-panel-2 flex flex-col gap-2">
            <span className="ss-eyebrow">Newer</span>
            <VerdictBadge verdict={comparison.new_verdict} />
          </div>
        </div>
        <dl className="ss-grid">
          <CountTile label="Fixed" value={comparison.counts.fixed} />
          <CountTile label="Remaining" value={comparison.counts.remaining} />
          <CountTile label="New" value={comparison.counts.new} />
          <CountTile
            label="Not confirmed fixed"
            value={comparison.counts.not_confirmed_fixed}
          />
        </dl>
      </Panel>

      {comparison.notes.length > 0 && (
        <Panel className="flex flex-col gap-3">
          <Heading level={2}>What was not checked</Heading>
          <ul className="ss-bullets">
            {comparison.notes.map((note) => (
              <li key={note}>{note}</li>
            ))}
          </ul>
        </Panel>
      )}

      <Bucket
        title="Fixed"
        detail="The newer scan looked where the finding was and no longer reports it."
        items={comparison.fixed}
        emptyText="Nothing was confirmed fixed."
      />
      <Bucket
        title="Remaining"
        detail="Still reported by the newer scan."
        items={comparison.remaining}
        emptyText="Nothing from the earlier scan is still reported."
      />
      <Bucket
        title="New"
        detail="Reported by the newer scan and not by the earlier one."
        items={comparison.new}
        emptyText="The newer scan reported nothing new."
      />
      <Bucket
        title="Not confirmed fixed"
        detail="Not in the newer scan, but the newer scan did not check where it was. These are not counted as fixed."
        items={comparison.not_confirmed_fixed}
        emptyText="Every disappeared finding was checked by the newer scan."
        showReason
      />

      <div className="ss-row">
        <Button onClick={() => onBackToReport(scanId)} icon="arrow-left">
          Back to report
        </Button>
      </div>
    </div>
  );
}

function CountTile({ label, value }: { label: string; value: number }) {
  return (
    <div className="ss-panel-2 flex flex-col gap-1">
      <dt className="ss-body-2">{label}</dt>
      <dd className="ss-stat">{value}</dd>
    </div>
  );
}

function Bucket({
  title,
  detail,
  items,
  emptyText,
  showReason = false,
}: {
  title: string;
  detail: string;
  items: ComparedFinding[];
  emptyText: string;
  showReason?: boolean;
}) {
  return (
    <Panel className="flex flex-col gap-4">
      <div className="flex flex-col gap-1">
        <Heading level={2}>{title}</Heading>
        <p className="ss-body-2">{detail}</p>
      </div>
      {items.length === 0 ? (
        <p className="ss-body-2">{emptyText}</p>
      ) : (
        <ul className="ss-list">
          {items.map((item, index) => (
            <li key={`${item.fingerprint}-${index}`} className="ss-panel-2 flex flex-col gap-2">
              <span className="ss-row">
                <SeverityBadge severity={item.severity} />
                <ScannerBadge scanner={item.scanner} />
                <span className="ss-mono break-all ss-muted">
                  {item.file} · line {item.line}
                </span>
              </span>
              <span style={{ fontWeight: 600 }}>{item.rule}</span>
              {item.subject ? (
                <span className="ss-body-2">
                  {SCANNER_LABEL[item.scanner]}: {item.subject}
                </span>
              ) : null}
              {showReason && item.reason_text ? (
                <span style={{ color: "var(--ss-amber)" }}>{item.reason_text}</span>
              ) : null}
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}
