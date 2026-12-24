import type { Finding, ScanReport } from "../api";
import {
  Button,
  CodeText,
  EmptyBlock,
  ErrorBlock,
  Heading,
  LoadingBlock,
  Panel,
  SCANNER_LABEL,
  SCANNER_ORDER,
  ScannerBadge,
  ScannerStateRow,
  SEVERITY_LABEL,
  SEVERITY_ORDER,
  SeverityBadge,
  VERDICT_HELP,
  VerdictBadge,
} from "../components/ui";
import { useScanReport } from "./ProgressScreen";

type ReportProps = {
  scanId: string;
  onOpenFinding: (findingId: string) => void;
  onNewScan: () => void;
  onOpenHistory: () => void;
};

/** The Report screen: a large verdict, the counts, then findings worst first. */
export function ReportScreen({
  scanId,
  onOpenFinding,
  onNewScan,
  onOpenHistory,
}: ReportProps) {
  const { report, error, loading, retry } = useScanReport(scanId);

  if (loading) return <LoadingBlock label="Loading the report…" />;
  if (error) {
    return <ErrorBlock title="The report could not be loaded" detail={error} onRetry={retry} />;
  }
  if (!report) {
    return (
      <EmptyBlock
        title="No report"
        detail="This scan has no report to show."
        action={<Button onClick={onNewScan}>New scan</Button>}
      />
    );
  }

  return (
    <div className="flex flex-col gap-6">
      <VerdictPanel report={report} />

      <CountsPanel report={report} />

      {report.findings.length === 0 ? (
        <EmptyBlock
          title="No findings"
          detail="None of the four scanners reported anything for this code."
        />
      ) : (
        <FindingsList findings={report.findings} onOpenFinding={onOpenFinding} />
      )}

      <NotesPanel report={report} />

      <div className="flex flex-wrap gap-3">
        <Button onClick={onNewScan}>New scan</Button>
        <Button variant="quiet" onClick={onOpenHistory}>
          Past scans
        </Button>
      </div>
    </div>
  );
}

function VerdictPanel({ report }: { report: ScanReport }) {
  const scanners = report.scanner_states;
  const skipped = report.skipped_files;
  return (
    <Panel className="flex flex-col gap-4">
      <Heading level={1}>Verdict</Heading>
      <div>
        <VerdictBadge verdict={report.verdict} large />
      </div>
      <p className="text-[#9FB0CC]">{VERDICT_HELP[report.verdict] ?? ""}</p>

      <ul aria-label="Scanner results" className="flex flex-col">
        {SCANNER_ORDER.map((scanner) => (
          <ScannerStateRow
            key={scanner}
            scanner={scanner}
            state={scanners[scanner] ?? "not_run"}
          />
        ))}
      </ul>

      {skipped > 0 && (
        <p className="text-[#F2B84B]">
          {skipped} file{skipped === 1 ? " was" : "s were"} skipped, so they were not
          checked.
        </p>
      )}
      <p className="text-sm text-[#9FB0CC]">
        Scanned {report.source === "zip" ? "an uploaded ZIP" : report.source}.
      </p>
    </Panel>
  );
}

function CountsPanel({ report }: { report: ScanReport }) {
  const total = report.findings.length;
  return (
    <Panel className="flex flex-col gap-4">
      <Heading level={2}>Counts</Heading>
      <dl className="grid grid-cols-2 gap-3 sm:grid-cols-5">
        <div className="rounded-lg border border-[#22304D] p-3">
          <dt className="text-sm text-[#9FB0CC]">Findings</dt>
          <dd className="text-3xl font-bold">{total}</dd>
        </div>
        {SEVERITY_ORDER.map((severity) => (
          <div key={severity} className="rounded-lg border border-[#22304D] p-3">
            <dt className="text-sm text-[#9FB0CC]">{SEVERITY_LABEL[severity]}</dt>
            <dd className="text-3xl font-bold">{report.counts[severity]}</dd>
          </div>
        ))}
      </dl>
    </Panel>
  );
}

function FindingsList({
  findings,
  onOpenFinding,
}: {
  findings: Finding[];
  onOpenFinding: (findingId: string) => void;
}) {
  return (
    <Panel className="flex flex-col gap-5">
      <Heading level={2}>Findings, worst first</Heading>
      {/*
        One flat list in the order the API returns: worst severity first. The
        list is not grouped by file, because grouping would let a lower
        severity finding sit above a higher one.
      */}
      <ul className="flex flex-col gap-3">
        {findings.map((finding) => (
          <li key={finding.id}>
            <button
              type="button"
              onClick={() => onOpenFinding(finding.id)}
              className="flex w-full flex-col gap-2 rounded-lg border border-[#22304D] p-4 text-left hover:border-[#4F9CF9]"
            >
              <span className="flex flex-wrap items-center gap-2">
                <SeverityBadge severity={finding.severity} />
                <ScannerBadge scanner={finding.scanner} />
                <span className="break-all font-mono text-sm text-[#9FB0CC]">
                  {finding.file} · line {finding.line}
                </span>
              </span>
              <span className="font-semibold">{finding.rule}</span>
              <CodeText>{finding.masked_snippet}</CodeText>
              <span className="text-sm text-[#4F9CF9]">Open finding →</span>
            </button>
          </li>
        ))}
      </ul>
    </Panel>
  );
}

function NotesPanel({ report }: { report: ScanReport }) {
  if (report.notes.length === 0) return null;
  return (
    <Panel className="flex flex-col gap-3">
      <Heading level={2}>Notes</Heading>
      <ul className="list-disc pl-5 text-[#9FB0CC]">
        {report.notes.map((note) => (
          <li key={note}>{note}</li>
        ))}
      </ul>
      <p className="text-sm text-[#9FB0CC]">
        These notes explain what was not checked. {SCANNER_LABEL.secrets},{" "}
        {SCANNER_LABEL.packages}, {SCANNER_LABEL.vulnerabilities} and{" "}
        {SCANNER_LABEL.risky_code} only cover what each one looks at.
      </p>
    </Panel>
  );
}
