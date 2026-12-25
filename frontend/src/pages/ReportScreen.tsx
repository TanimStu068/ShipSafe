import { useEffect, useState } from "react";
import {
  getLanguages,
  getHistory,
  isPlantedDemo,
  type Finding,
  type HistoryEntry,
  type ScanReport,
} from "../api";
import { FixAgent } from "../components/FixAgent";
import {
  Button,
  CodeText,
  EmptyBlock,
  ErrorBlock,
  FileKindBadge,
  Heading,
  IncompleteBadge,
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
} from "../components/ui";
import { TrafficLight } from "../components/TrafficLight";
import {
  countInTestOrExample,
  groupRepeatedFindings,
  splitFixFirst,
  type FindingGroup,
} from "../priority";
import { useScanReport } from "./ProgressScreen";

type ReportProps = {
  scanId: string;
  onOpenFinding: (findingId: string) => void;
  /** Repeat this scan. Only offered for a public GitHub source. */
  onRescan: (scanId: string) => void;
  /** Compare this scan with an earlier one. */
  onCompare: (scanId: string, oldId: string) => void;
  onNewScan: () => void;
  onOpenHistory: () => void;
  onLoggedOut: () => void;
};

/** The Report screen: a large verdict, the counts, then findings worst first. */
export function ReportScreen({
  scanId,
  onOpenFinding,
  onRescan,
  onCompare,
  onNewScan,
  onOpenHistory,
  onLoggedOut,
}: ReportProps) {
  const { report, error, loading, retry } = useScanReport(scanId);
  const [noticePending, setNoticePending] = useState(false);

  useEffect(() => {
    let cancelled = false;
    getLanguages()
      .then((value) => {
        if (!cancelled) setNoticePending(value.notice_required);
      })
      .catch(() => {
        // The server still enforces the notice; only the early hint is lost.
      });
    return () => {
      cancelled = true;
    };
  }, []);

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
      <VerdictPanel report={report} onRescan={onRescan} />

      <CountsPanel report={report} />

      {report.findings.length === 0 ? (
        <EmptyBlock
          title="No findings"
          detail="None of the four scanners reported anything for this code."
        />
      ) : (
        <PrioritisedFindings
          findings={report.findings}
          onOpenFinding={onOpenFinding}
          planted={isPlantedDemo(report.source)}
          noticePending={noticePending}
          onLoggedOut={onLoggedOut}
        />
      )}

      <NotesPanel report={report} />

      <ActionsPanel
        report={report}
        onRescan={onRescan}
        onCompare={onCompare}
        onNewScan={onNewScan}
        onOpenHistory={onOpenHistory}
      />
    </div>
  );
}

/**
 * Rescan and Compare, next to the existing actions.
 *
 * An uploaded ZIP cannot be rescanned: there is nothing to fetch again, so the
 * screen says so instead of offering a button that would fail.
 */
function ActionsPanel({
  report,
  onRescan,
  onCompare,
  onNewScan,
  onOpenHistory,
}: {
  report: ScanReport;
  onRescan: (scanId: string) => void;
  onCompare: (scanId: string, oldId: string) => void;
  onNewScan: () => void;
  onOpenHistory: () => void;
}) {
  const [others, setOthers] = useState<HistoryEntry[] | null>(null);
  const [pickError, setPickError] = useState<string | null>(null);
  const isGithub = report.source.startsWith("github:");
  const planted = isPlantedDemo(report.source);

  async function openPicker() {
    setPickError(null);
    try {
      const history = await getHistory();
      setOthers(history.scans.filter((entry) => entry.id !== report.id));
    } catch {
      setPickError("The list of earlier scans could not be loaded.");
    }
  }

  return (
    <Panel className="flex flex-col gap-4">
      <Heading level={2}>Scan again</Heading>
      <div className="flex flex-wrap gap-3">
        {isGithub ? (
          <Button onClick={() => onRescan(report.id)}>Rescan</Button>
        ) : planted ? (
          <p className="text-[#9FB0CC]">
            A demo scan cannot be rescanned. Press “Try a vulnerable app”
            on Home to generate a fresh one.
          </p>
        ) : (
          <p className="text-[#9FB0CC]">
            An uploaded ZIP cannot be fetched again, so upload it again to compare.
          </p>
        )}
        <Button variant="quiet" onClick={() => void openPicker()}>
          Compare with an earlier scan
        </Button>
        <Button onClick={onNewScan}>New scan</Button>
        <Button variant="quiet" onClick={onOpenHistory}>
          Past scans
        </Button>
      </div>

      {pickError && (
        <p role="alert" className="text-[#F0616D]">
          {pickError}
        </p>
      )}

      {others !== null && others.length === 0 && (
        <p className="text-[#9FB0CC]">There is no other scan to compare with yet.</p>
      )}

      {others !== null && others.length > 0 && (
        <ul aria-label="Earlier scans" className="flex flex-col gap-2">
          {others.map((entry) => (
            <li key={entry.id}>
              <Button variant="quiet" onClick={() => onCompare(report.id, entry.id)}>
                Compare with{" "}
                {isPlantedDemo(entry.source)
                  ? "an earlier demo app"
                  : entry.source === "zip"
                    ? "an uploaded ZIP"
                    : entry.source}{" "}
                ·{" "}
                {entry.finding_count} findings
              </Button>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}

/** True when this scan's source can be fetched again, so a retry can work.
 *
 * An uploaded ZIP and the demo app have nothing to fetch: the answer is to
 * upload or generate again, not to offer a button that would fail.
 */
function canRetry(report: ScanReport): boolean {
  return report.source.startsWith("github:");
}

function VerdictPanel({
  report,
  onRescan,
}: {
  report: ScanReport;
  onRescan: (scanId: string) => void;
}) {
  const scanners = report.scanner_states;
  const failures = report.scanner_failures ?? {};
  const skipped = report.skipped_files;
  const planted = isPlantedDemo(report.source);
  const incomplete = report.incomplete ?? false;
  const retryable = canRetry(report);
  return (
    <Panel className="flex flex-col gap-4">
      <Heading level={1}>Verdict</Heading>
      {planted && (
        <p
          role="note"
          className="rounded-lg border border-[#F2B84B] px-3 py-2 font-semibold text-[#F2B84B]"
        >
          Planted flaws: every finding below is a flaw ShipSafe put into its own
          demo app on purpose. None of them is a problem in your code.
        </p>
      )}
      <TrafficLight verdict={report.verdict} />
      {incomplete && (
        <p className="flex flex-wrap items-center gap-2">
          <IncompleteBadge />
          <span className="text-sm text-[#9FB0CC]">
            A scanner did not finish, so this report does not cover everything.
          </span>
        </p>
      )}
      <p className="text-[#9FB0CC]">{VERDICT_HELP[report.verdict] ?? ""}</p>

      <ul aria-label="Scanner results" className="flex flex-col">
        {SCANNER_ORDER.map((scanner) => (
          <ScannerStateRow
            key={scanner}
            scanner={scanner}
            state={scanners[scanner] ?? "not_run"}
            reason={failures[scanner]}
            action={
              failures[scanner] && retryable ? (
                <Button variant="quiet" onClick={() => onRescan(report.id)}>
                  Retry
                </Button>
              ) : undefined
            }
          />
        ))}
      </ul>

      {!retryable &&
        SCANNER_ORDER.some((scanner) => failures[scanner]) && (
          <p className="text-sm text-[#9FB0CC]">
            {planted
              ? "This scan cannot be repeated. Press “Try a vulnerable app” on Home to generate a fresh one."
              : "An uploaded ZIP cannot be fetched again, so upload it again to retry."}
          </p>
        )}

      {skipped > 0 && (
        <p className="text-[#F2B84B]">
          {skipped} file{skipped === 1 ? " was" : "s were"} skipped, so they were not
          checked.
        </p>
      )}
      <p className="text-sm text-[#9FB0CC]">
        Scanned{" "}
        {planted
          ? "ShipSafe's own demo app, generated for this run and kept in memory only"
          : report.source === "zip"
            ? "an uploaded ZIP"
            : report.source}
        .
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

/**
 * "Fix these first" (at most three findings) and everything else below it.
 *
 * The short list is chosen by severity, with leaked secrets and missing
 * packages first inside one severity. The rest keeps the order the API
 * returned, worst severity first.
 */
function PrioritisedFindings({
  findings,
  onOpenFinding,
  planted,
  noticePending,
  onLoggedOut,
}: {
  findings: Finding[];
  onOpenFinding: (findingId: string) => void;
  planted: boolean;
  noticePending: boolean;
  onLoggedOut: () => void;
}) {
  const { first, rest } = splitFixFirst(findings);
  const label = planted ? "Planted flaws, worst first" : "Fix these first";
  return (
    <>
      <FindingsList
        title={planted ? "Planted flaws to look at first" : "Fix these first"}
        description={
          planted
            ? "These are the planted flaws ShipSafe wrote into its own demo app, " +
              "worst severity first. They are examples, not problems in your code."
            : "The findings most worth acting on: worst severity first, and inside " +
              "one severity a leaked secret or a package missing from the public " +
              "registry comes before anything else."
        }
        listLabel={label}
        findings={first}
        onOpenFinding={onOpenFinding}
        planted={planted}
        noticePending={noticePending}
        onLoggedOut={onLoggedOut}
      />
      {rest.length > 0 && (
        <FindingsList
          title={planted ? "All other planted flaws" : "All other findings"}
          description={
            planted
              ? "Every remaining planted flaw, worst severity first."
              : "Every remaining finding, worst severity first."
          }
          listLabel={planted ? "All other planted flaws" : "All other findings"}
          findings={rest}
          onOpenFinding={onOpenFinding}
          planted={planted}
          noticePending={noticePending}
          onLoggedOut={onLoggedOut}
          grouped
        />
      )}
    </>
  );
}

function FindingsList({
  title,
  description,
  listLabel,
  findings,
  onOpenFinding,
  planted = false,
  noticePending = false,
  onLoggedOut,
  grouped = false,
}: {
  title: string;
  description: string;
  listLabel: string;
  findings: Finding[];
  onOpenFinding: (findingId: string) => void;
  planted?: boolean;
  noticePending?: boolean;
  onLoggedOut: () => void;
  grouped?: boolean;
}) {
  const groups = grouped ? groupRepeatedFindings(findings) : null;
  const testOrExample = grouped ? countInTestOrExample(findings) : 0;
  return (
    <Panel className="flex flex-col gap-5">
      <Heading level={2}>{title}</Heading>
      <p className="text-[#9FB0CC]">{description}</p>
      {groups && (
        <p className="text-sm text-[#9FB0CC]">
          {findings.length} finding{findings.length === 1 ? "" : "s"} in{" "}
          {groups.length} group{groups.length === 1 ? "" : "s"}. A group is the
          same rule in the same file; every finding is still listed below.
          {testOrExample > 0 &&
            ` ${testOrExample} of them sit in a file that looks like test or ` +
              "example data, and are labelled so."}
        </p>
      )}
      {/*
        The short "fix first" list stays flat, so a lower severity finding can
        never sit above a higher one. The long list is grouped by rule and file
        for readability, with every finding still shown inside its group.
      */}
      {groups ? (
        <ul aria-label={listLabel} className="flex flex-col gap-3">
          {groups.map((group) => (
            <li key={group.key}>
              <FindingGroupCard
                group={group}
                onOpenFinding={onOpenFinding}
                planted={planted}
                noticePending={noticePending}
                onLoggedOut={onLoggedOut}
              />
            </li>
          ))}
        </ul>
      ) : (
        <ul aria-label={listLabel} className="flex flex-col gap-3">
          {findings.map((finding) => (
            <li key={finding.id}>
              <FindingCard
                finding={finding}
                onOpenFinding={onOpenFinding}
                planted={planted}
                noticePending={noticePending}
                onLoggedOut={onLoggedOut}
              />
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}

function FindingCard({
  finding,
  onOpenFinding,
  planted,
  noticePending,
  onLoggedOut,
}: {
  finding: Finding;
  onOpenFinding: (findingId: string) => void;
  planted: boolean;
  noticePending: boolean;
  onLoggedOut: () => void;
}) {
  return (
    <div className="flex flex-col gap-3 rounded-lg border border-[#22304D] p-4">
      <button
        type="button"
        onClick={() => onOpenFinding(finding.id)}
        className="flex w-full flex-col gap-2 text-left"
      >
        <span className="flex flex-wrap items-center gap-2">
          <SeverityBadge severity={finding.severity} />
          <ScannerBadge scanner={finding.scanner} />
          <FileKindBadge kind={finding.file_kind} />
          <span className="break-all font-mono text-sm text-[#9FB0CC]">
            {finding.file} · line {finding.line}
          </span>
        </span>
        <span className="font-semibold">{finding.rule}</span>
        {planted && (
          <span className="text-sm font-semibold text-[#F2B84B]">
            Planted flaw
          </span>
        )}
        <CodeText>{finding.masked_snippet}</CodeText>
        <span className="text-sm text-[#4F9CF9]">Open finding →</span>
      </button>
      {/*
        One agent per finding. It works on ShipSafe's copy only, and a
        failure offers the copy-prompt route instead of leaving the
        reader with nothing.
      */}
      <FixAgent
        findingId={finding.id}
        compact
        disabled={noticePending}
        disabledReason="Read and accept the Gemini free-tier notice on a finding before using Fix with AI."
        onLoggedOut={onLoggedOut}
        fallback={
          <Button variant="quiet" onClick={() => onOpenFinding(finding.id)}>
            Open the finding to copy the prompt instead
          </Button>
        }
      />
    </div>
  );
}

/** The same rule in the same file, shown once with every line listed. */
function FindingGroupCard({
  group,
  onOpenFinding,
  planted,
  noticePending,
  onLoggedOut,
}: {
  group: FindingGroup;
  onOpenFinding: (findingId: string) => void;
  planted: boolean;
  noticePending: boolean;
  onLoggedOut: () => void;
}) {
  const [open, setOpen] = useState(false);
  const first = group.findings[0];
  const lines = group.findings.map((item) => item.line);
  return (
    <div className="flex flex-col gap-3 rounded-lg border border-[#22304D] p-4">
      <div className="flex flex-wrap items-center gap-2">
        <SeverityBadge severity={group.severity} />
        <ScannerBadge scanner={group.scanner} />
        <FileKindBadge kind={group.fileKind} />
        <span className="rounded-md border border-[#22304D] px-2 py-0.5 text-sm font-semibold">
          {group.findings.length} finding{group.findings.length === 1 ? "" : "s"}
        </span>
      </div>
      <p className="font-semibold">{group.rule}</p>
      <p className="break-all font-mono text-sm text-[#9FB0CC]">{group.file}</p>
      <p className="text-sm text-[#9FB0CC]">
        Line{lines.length === 1 ? "" : "s"} {lines.join(", ")}
      </p>
      {planted && (
        <p className="text-sm font-semibold text-[#F2B84B]">Planted flaw</p>
      )}
      <div className="flex flex-wrap gap-2">
        <Button variant="quiet" onClick={() => onOpenFinding(first.id)}>
          Open the first finding →
        </Button>
        <Button variant="quiet" onClick={() => setOpen((value) => !value)}>
          {open ? "Hide every finding" : "Show every finding"}
        </Button>
      </div>
      {open && (
        <ul aria-label={`${group.rule} in ${group.file}`} className="flex flex-col gap-3">
          {group.findings.map((finding) => (
            <li key={finding.id}>
              <FindingCard
                finding={finding}
                onOpenFinding={onOpenFinding}
                planted={planted}
                noticePending={noticePending}
                onLoggedOut={onLoggedOut}
              />
            </li>
          ))}
        </ul>
      )}
    </div>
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
