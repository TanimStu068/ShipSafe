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
      <Panel className="flex flex-col gap-4">
        <Heading level={1}>Comparison</Heading>
        <p className="text-[#9FB0CC]">
          The newer scan on the left of each pair is compared with the earlier one.
        </p>
        <div className="flex flex-col gap-3 sm:flex-row sm:flex-wrap sm:items-center">
          <VerdictPair label="Earlier" verdict={comparison.old_verdict} />
          <VerdictPair label="Newer" verdict={comparison.new_verdict} />
        </div>
        <dl className="grid grid-cols-2 gap-3 sm:grid-cols-4">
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
          <ul className="list-disc pl-5 text-[#9FB0CC]">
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

      <div className="flex flex-wrap gap-3">
        <Button onClick={() => onBackToReport(scanId)}>Back to report</Button>
        <Button variant="quiet" onClick={onNewScan}>
          New scan
        </Button>
      </div>
    </div>
  );
}

function VerdictPair({ label, verdict }: { label: string; verdict: string }) {
  return (
    <div className="flex flex-wrap items-center gap-2">
      <span className="text-sm text-[#9FB0CC]">{label}</span>
      <VerdictBadge verdict={verdict} />
    </div>
  );
}

function CountTile({ label, value }: { label: string; value: number }) {
  return (
    <div className="rounded-lg border border-[#22304D] p-3">
      <dt className="text-sm text-[#9FB0CC]">{label}</dt>
      <dd className="text-3xl font-bold">{value}</dd>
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
      <Heading level={2}>{title}</Heading>
      <p className="text-[#9FB0CC]">{detail}</p>
      {items.length === 0 ? (
        <p className="text-[#9FB0CC]">{emptyText}</p>
      ) : (
        <ul className="flex flex-col gap-3">
          {items.map((item, index) => (
            <li
              key={`${item.fingerprint}-${index}`}
              className="flex flex-col gap-2 rounded-lg border border-[#22304D] p-4"
            >
              <span className="flex flex-wrap items-center gap-2">
                <SeverityBadge severity={item.severity} />
                <ScannerBadge scanner={item.scanner} />
                <span className="break-all font-mono text-sm text-[#9FB0CC]">
                  {item.file} · line {item.line}
                </span>
              </span>
              <span className="font-semibold">{item.rule}</span>
              {item.subject ? (
                <span className="text-sm text-[#9FB0CC]">
                  {SCANNER_LABEL[item.scanner]}: {item.subject}
                </span>
              ) : null}
              {showReason && item.reason_text ? (
                <span className="text-[#F2B84B]">{item.reason_text}</span>
              ) : null}
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}
