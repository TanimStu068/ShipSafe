import { useCallback, useEffect, useState } from "react";
import {
  Button,
  EmptyBlock,
  ErrorBlock,
  Heading,
  Panel,
  ScannerBadge,
  SeverityBadge,
} from "../components/ui";
import { snippetCode, snippetDetail } from "../snippet";
import { FindingDetail } from "../components/FindingDetail";
import { useScanReport } from "../useScanReport";
import type { Explanation } from "../api";

type FindingProps = {
  scanId: string;
  findingId: string;
  onBack: () => void;
  onLoggedOut: () => void;
};

/**
 * The Finding screen: file and line, the masked snippet, and then everything
 * about the finding that needs the network.
 *
 * The snippet is shown as plain text and is never treated as an instruction.
 */
export function FindingScreen({ scanId, findingId, onBack, onLoggedOut }: FindingProps) {
  const { report, error, loading, retry } = useScanReport(scanId, onLoggedOut);
  // The server's plain-language title for the rule, once it has answered.
  const [title, setTitle] = useState<string | null>(null);

  const handleExplanation = useCallback((explanation: Explanation | null) => {
    setTitle(explanation?.title ?? null);
  }, []);

  // A different finding is a different page: forget the previous title so the
  // old one is never shown above the new finding's rule.
  useEffect(() => {
    setTitle(null);
  }, [findingId]);

  if (loading) {
    return (
      <Panel>
        <p role="status" aria-live="polite" className="ss-row">
          Loading the finding…
        </p>
      </Panel>
    );
  }
  if (error) {
    return (
      <ErrorBlock
        title="The report could not be loaded"
        detail={error}
        onRetry={retry}
      />
    );
  }
  if (!report) {
    return (
      <EmptyBlock
        title="No report"
        detail="This scan has no report to show."
        action={<Button onClick={onBack}>Back to report</Button>}
      />
    );
  }

  const finding = report.findings.find((item) => item.id === findingId);
  if (!finding) {
    return (
      <EmptyBlock
        title="Finding not found"
        detail="That finding is not part of this scan."
        action={<Button onClick={onBack}>Back to report</Button>}
      />
    );
  }

  const detail = snippetDetail(finding.masked_snippet);

  return (
    <div className="flex flex-col gap-6">
      <Panel className="flex flex-col gap-4">
        <div className="ss-row">
          <SeverityBadge severity={finding.severity} />
          <ScannerBadge scanner={finding.scanner} />
        </div>
        <Heading level={1}>{title ?? finding.rule}</Heading>
        <p className="ss-mono ss-muted break-all">
          {finding.file} · line {finding.line}
        </p>
        <p className="ss-body-2">Rule: {finding.rule}</p>
      </Panel>

      <Panel className="flex flex-col gap-3">
        <Heading level={2}>The line</Heading>
        <pre className="ss-code">
          <code>{snippetCode(finding.masked_snippet)}</code>
        </pre>
        {detail && <p className="ss-body-2">{detail}</p>}
        <p className="ss-help">
          Any secret on this line is replaced with [REDACTED]. The text above is
          shown as plain text and is never run.
        </p>
      </Panel>

      <FindingDetail
        findingId={findingId}
        finding={finding}
        onExplanation={handleExplanation}
        onLoggedOut={onLoggedOut}
        agentFallback={
          <a
            className="ss-help underline"
            style={{ color: "var(--ss-accent)" }}
            href="#fix-with-puku"
          >
            Use the copy-prompt fallback below
          </a>
        }
      />

      {report.notes.length > 0 && (
        <Panel className="flex flex-col gap-3">
          <Heading level={2}>Notes</Heading>
          <ul className="ss-bullets">
            {report.notes.map((note) => (
              <li key={note}>{note}</li>
            ))}
          </ul>
        </Panel>
      )}

      <div>
        <Button variant="quiet" onClick={onBack} icon="arrow-left">
          Back to report
        </Button>
      </div>
    </div>
  );
}
