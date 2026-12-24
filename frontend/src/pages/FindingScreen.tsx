import { useMemo, useState } from "react";
import type { Finding } from "../api";
import { ruleHelp, snippetCode, snippetDetail } from "../explanations";
import {
  Button,
  CodeText,
  EmptyBlock,
  ErrorBlock,
  Heading,
  LoadingBlock,
  Panel,
  ScannerBadge,
  SeverityBadge,
} from "../components/ui";
import { useScanReport } from "./ProgressScreen";

type FindingProps = {
  scanId: string;
  findingId: string;
  onBack: () => void;
};

/**
 * The Finding screen: file and line, the masked snippet, why it matters, how
 * to fix it, and a prompt to copy for a coding agent.
 *
 * The explanation text is ShipSafe's own, from a table keyed by rule name. The
 * snippet is shown as plain text and is never treated as an instruction.
 */
export function FindingScreen({ scanId, findingId, onBack }: FindingProps) {
  const { report, error, loading, retry } = useScanReport(scanId);
  const [copied, setCopied] = useState(false);

  const finding = useMemo(
    () => report?.findings.find((item) => item.id === findingId) ?? null,
    [report, findingId],
  );

  if (loading) return <LoadingBlock label="Loading the finding…" />;
  if (error) {
    return (
      <ErrorBlock title="The finding could not be loaded" detail={error} onRetry={retry} />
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
  if (!finding) {
    return (
      <EmptyBlock
        title="Finding not found"
        detail="That finding is not part of this scan."
        action={<Button onClick={onBack}>Back to report</Button>}
      />
    );
  }

  const help = ruleHelp(finding.rule);
  const code = snippetCode(finding.masked_snippet);
  const detail = snippetDetail(finding.masked_snippet);
  const prompt = buildPrompt(finding, help.fix);

  async function copyPrompt() {
    try {
      await navigator.clipboard.writeText(prompt);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2500);
    } catch {
      // Clipboard access needs a secure context. On plain HTTP the text below
      // stays selectable, so the prompt can still be copied by hand.
      setCopied(false);
    }
  }

  return (
    <div className="flex flex-col gap-6">
      <Panel className="flex flex-col gap-4">
        <div className="flex flex-wrap items-center gap-2">
          <SeverityBadge severity={finding.severity} />
          <ScannerBadge scanner={finding.scanner} />
        </div>
        <Heading level={1}>{help.title}</Heading>
        <p className="font-mono text-sm break-all text-[#9FB0CC]">
          {finding.file} · line {finding.line}
        </p>
        <p className="text-sm text-[#9FB0CC]">Rule: {finding.rule}</p>
      </Panel>

      <Panel className="flex flex-col gap-3">
        <Heading level={2}>The line</Heading>
        <CodeText>{code}</CodeText>
        {detail && <p className="text-[#9FB0CC]">{detail}</p>}
        <p className="text-sm text-[#9FB0CC]">
          Any secret on this line is replaced with [REDACTED]. The text above is
          shown as plain text and is never run.
        </p>
      </Panel>

      <Panel className="flex flex-col gap-3">
        <Heading level={2}>Why it matters</Heading>
        <p>{help.why}</p>
      </Panel>

      <Panel className="flex flex-col gap-3">
        <Heading level={2}>How to fix it</Heading>
        <p>{help.fix}</p>
      </Panel>

      <Panel className="flex flex-col gap-3">
        <Heading level={2}>Fix with Puku</Heading>
        <p className="text-[#9FB0CC]">
          Copy this prompt into your coding agent. It contains no secret, only the
          masked line and ShipSafe's own wording.
        </p>
        <CodeText>{prompt}</CodeText>
        <div className="flex flex-wrap items-center gap-3">
          <Button onClick={() => void copyPrompt()}>
            {copied ? "Copied" : "Copy prompt"}
          </Button>
          <span aria-live="polite" className="text-sm text-[#9FB0CC]">
            {copied
              ? "The prompt is on your clipboard."
              : "If the button does nothing, select the text above and copy it."}
          </span>
        </div>
      </Panel>

      <div>
        <Button variant="quiet" onClick={onBack}>
          Back to report
        </Button>
      </div>
    </div>
  );
}

function buildPrompt(finding: Finding, fix: string): string {
  const code = snippetCode(finding.masked_snippet);
  return [
    `Fix this finding in ${finding.file} at line ${finding.line}.`,
    "",
    `Rule: ${finding.rule}`,
    `Severity: ${finding.severity}`,
    "",
    "The line as ShipSafe saw it (any secret is masked):",
    code,
    "",
    `Suggested change: ${fix}`,
    "",
    "Change only what is needed for this finding. Do not add new dependencies.",
    "Do not print or write any secret. Show me the diff when you are done.",
  ].join("\n");
}
