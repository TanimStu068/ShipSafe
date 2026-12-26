import { useEffect, useRef, useState } from "react";
import {
  getHistory,
  getLanguages,
  type Finding,
  type HistoryEntry,
  type ScanReport,
} from "../api";
import { FixAgent } from "../components/FixAgent";
import { FindingDetail } from "../components/FindingDetail";
import { ImprovedPanel } from "../components/ImprovedPanel";
import { ProjectDownload } from "../components/ProjectDownload";
import { RescanWithFixes } from "../components/RescanWithFixes";
import { SEVERITY_COLOUR, SeverityDonut } from "../components/Charts";
import { TrafficLight } from "../components/TrafficLight";
import {
  Alert,
  Button,
  CodeText,
  EmptyBlock,
  ErrorBlock,
  FileKindBadge,
  Heading,
  Icon,
  IncompleteBadge,
  LoadingBlock,
  Panel,
  SCANNER_LABEL,
  SCANNER_ORDER,
  ScannerBadge,
  ScannerCard,
  SEVERITY_LABEL,
  SEVERITY_ORDER,
  SeverityBadge,
  VERDICT_HELP,
} from "../components/ui";
import { snippetCode, snippetDetail } from "../snippet";
import {
  NO_FILTERS,
  PAGE_SIZE,
  countInTestOrExample,
  filterFindings,
  groupByFile,
  isFiltered,
  paginate,
  splitFixFirst,
  type FindingFilters,
  type FileGroup,
} from "../priority";
import { useScanReport } from "../useScanReport";

type ReportProps = {
  scanId: string;
  onOpenFinding: (findingId: string) => void;
  /** Repeat this scan. Only offered for a public GitHub source. */
  onRescan: (scanId: string) => void;
  /** Scan the held copy again with every proven fix applied. */
  onRescanWithFixes: (scanId: string) => void;
  /** Compare this scan with an earlier one. */
  onCompare: (scanId: string, oldId: string) => void;
  onNewScan: () => void;
  onOpenHistory: () => void;
  onLoggedOut: () => void;
};

/**
 * The Report screen.
 *
 * A verdict card, a summary row, the three findings most worth acting on, and
 * then every remaining finding in a searchable, filterable list grouped by
 * file. A finding opens in a side panel, so the reader keeps their place in
 * the list; the full finding screen is one button away.
 *
 * Nothing here hides a finding or changes a severity. The summary counts the
 * whole scan, a filter only narrows what is on screen, and a file that looks
 * like test or example data is labelled rather than removed.
 */
export function ReportScreen({
  scanId,
  onOpenFinding,
  onRescan,
  onRescanWithFixes,
  onCompare,
  onNewScan,
  onOpenHistory,
  onLoggedOut,
}: ReportProps) {
  const { report, error, loading, retry } = useScanReport(scanId, onLoggedOut);
  const [noticePending, setNoticePending] = useState(false);
  const [openId, setOpenId] = useState<string | null>(null);
  // Bumped whenever a fix finishes, so the project download asks the server
  // again and its count of fixed files goes up.
  const [fixes, setFixes] = useState(0);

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

  // The panel belongs to this scan. When the scan changes it closes, rather
  // than showing a finding from a different report.
  useEffect(() => {
    setOpenId(null);
  }, [scanId]);

  if (loading) return <LoadingBlock label="Loading the report…" />;
  if (error) {
    return (
      <ErrorBlock title="The report could not be loaded" detail={error} onRetry={retry} />
    );
  }
  if (!report) {
    return (
      <EmptyBlock
        title="No report"
        detail="This scan has no report to show."
        action={<Button onClick={onNewScan}>Go to Home</Button>}
      />
    );
  }

  const openFinding = report.findings.find((item) => item.id === openId) ?? null;
  const planted = report.source.startsWith("demo:");
  const { first, rest } = splitFixFirst(report.findings);
  const onFixResult = () => setFixes((value) => value + 1);

  return (
    <div className="flex flex-col gap-6">
      <VerdictCard
        report={report}
        onRescan={onRescan}
        onCompare={onCompare}
        onOpenHistory={onOpenHistory}
      />

      {/* Only on a report that came from scanning the held copy again with
          proven fixes applied, so its parent is the scan the reader started
          with. Nothing is claimed here that the server's comparison did not
          prove. */}
      {report.parent_scan_id ? (
        <ImprovedPanel
          scanId={scanId}
          parentScanId={report.parent_scan_id}
          onCompare={onCompare}
          onLoggedOut={onLoggedOut}
        />
      ) : null}

      <SummaryRow report={report} onRescan={onRescan} />

      <Panel className="flex flex-col gap-3">
        <Heading level={2}>Your project</Heading>
        <p className="ss-body-2">
          Download the code ShipSafe scanned as a ZIP, with every fix that
          passed its own rescan applied to it. Nothing is pushed anywhere: the
          download is yours to apply, review and test.
        </p>
        <ProjectDownload
          scanId={scanId}
          refresh={fixes}
          onLoggedOut={onLoggedOut}
        />
        {/* A report that is itself the result of scanning with fixes applied
            has nothing further to apply: its copy already holds every proven
            fix. Scanning it again would only repeat the same scan. */}
        {report.parent_scan_id ? null : (
          <RescanWithFixes
            scanId={scanId}
            refresh={fixes}
            onRescan={onRescanWithFixes}
            onLoggedOut={onLoggedOut}
          />
        )}
      </Panel>

      {report.findings.length === 0 ? (
        <EmptyBlock
          title="No findings"
          detail="None of the four scanners reported anything for this code."
        />
      ) : (
        <>
          <FixFirst
            findings={first}
            planted={planted}
            noticePending={noticePending}
            onFixResult={onFixResult}
            onInspect={setOpenId}
            onOpenFinding={onOpenFinding}
            onLoggedOut={onLoggedOut}
          />
          {rest.length > 0 && (
            <AllFindings
              findings={rest}
              total={report.findings.length}
              planted={planted}
              noticePending={noticePending}
              onFixResult={onFixResult}
              onInspect={setOpenId}
              onOpenFinding={onOpenFinding}
              onLoggedOut={onLoggedOut}
            />
          )}
        </>
      )}

      <NotesPanel report={report} />

      {openFinding && (
        <FindingDrawer
          finding={openFinding}
          noticePending={noticePending}
          onFixResult={onFixResult}
          onClose={() => setOpenId(null)}
          onOpenFull={() => onOpenFinding(openFinding.id)}
          onLoggedOut={onLoggedOut}
        />
      )}
    </div>
  );
}

/* --------------------------------------------------------------- verdict */

function VerdictCard({
  report,
  onRescan,
  onCompare,
  onOpenHistory,
}: {
  report: ScanReport;
  onRescan: (scanId: string) => void;
  onCompare: (scanId: string, oldId: string) => void;
  onOpenHistory: () => void;
}) {
  const planted = report.source.startsWith("demo:");
  const isGithub = report.source.startsWith("github:");
  const incomplete = report.incomplete ?? false;
  const [others, setOthers] = useState<HistoryEntry[] | null>(null);
  const [pickError, setPickError] = useState<string | null>(null);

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
    <Panel glow className="flex flex-col gap-5">
      <div className="ss-row" style={{ justifyContent: "space-between" }}>
        <Heading level={1}>Verdict</Heading>
        <span className="ss-help">{formatWhen(report.created_at)}</span>
      </div>

      <TrafficLight verdict={report.verdict} />

      {planted && (
        <p role="note" className="ss-alert ss-alert-amber">
          Planted flaws: every finding below is a flaw ShipSafe put into its own
          demo app on purpose. None of them is a problem in your code.
        </p>
      )}

      {incomplete && (
        <div className="ss-row">
          <IncompleteBadge />
          <span className="ss-body-2">
            A scanner did not finish, so this report does not cover everything.
          </span>
        </div>
      )}

      <p className="ss-body-2">{VERDICT_HELP[report.verdict] ?? ""}</p>

      <p className="ss-mono ss-muted break-all">{sourceLabel(report.source)}</p>
      <p className="ss-help">
        Scanned{" "}
        {planted
          ? "ShipSafe's own demo app, generated for this run and kept in memory only"
          : report.source === "zip"
            ? "an uploaded ZIP"
            : report.source}
        .
      </p>

      {report.skipped_files > 0 && (
        <p style={{ color: "var(--ss-amber)" }}>
          {report.skipped_files} file{report.skipped_files === 1 ? " was" : "s were"}{" "}
          skipped, so they were not checked.
        </p>
      )}

      <div className="ss-row">
        {isGithub ? (
          <Button onClick={() => onRescan(report.id)} icon="search">
            Rescan
          </Button>
        ) : (
          <span className="ss-help">
            {planted
              ? "A demo scan cannot be repeated. Press “Try a vulnerable app” on Home to generate a fresh one."
              : "An uploaded ZIP cannot be fetched again, so upload it again to compare."}
          </span>
        )}
        <Button variant="quiet" onClick={() => void openPicker()}>
          Compare with an earlier scan
        </Button>
        <Button variant="quiet" onClick={onOpenHistory} icon="clock">
          Past scans
        </Button>
      </div>

      {pickError && <Alert tone="red">{pickError}</Alert>}

      {others !== null && others.length === 0 && (
        <p className="ss-body-2">There is no other scan to compare with yet.</p>
      )}

      {others !== null && others.length > 0 && (
        <ul aria-label="Earlier scans" className="ss-list">
          {others.map((entry) => (
            <li key={entry.id}>
              <Button variant="quiet" size="sm" onClick={() => onCompare(report.id, entry.id)}>
                Compare with {sourceLabel(entry.source)} · {entry.finding_count} findings
              </Button>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}

function sourceLabel(source: string): string {
  if (source.startsWith("demo:")) return "ShipSafe's own demo app";
  if (source === "zip") return "Uploaded ZIP";
  return source;
}

function formatWhen(value: string): string {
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

/* --------------------------------------------------------------- summary */

function SummaryRow({
  report,
  onRescan,
}: {
  report: ScanReport;
  onRescan: (scanId: string) => void;
}) {
  const total = report.findings.length;
  const failures = report.scanner_failures ?? {};
  const isGithub = report.source.startsWith("github:");
  const planted = report.source.startsWith("demo:");

  return (
    <div className="ss-grid-summary">
      <Panel className="flex flex-col items-center gap-3">
        <Heading level={2}>Findings by severity</Heading>
        <SeverityDonut counts={report.counts} total={total} />
      </Panel>

      <div className="flex flex-col gap-4">
        <Panel className="flex flex-col gap-4">
          <Heading level={2}>Counts</Heading>
          <dl className="ss-grid-counts">
            <div className="ss-panel-2 flex flex-col gap-1">
              <dt className="ss-body-2">Findings</dt>
              <dd className="ss-stat">{total}</dd>
            </div>
            {SEVERITY_ORDER.map((severity) => (
              <div key={severity} className="ss-panel-2 flex flex-col gap-1">
                <dt className="ss-body-2 ss-row gap-2">
                  <span
                    aria-hidden="true"
                    className="ss-legend-dot"
                    style={{ backgroundColor: SEVERITY_COLOUR[severity] }}
                  />
                  {SEVERITY_LABEL[severity]}
                </dt>
                <dd className="ss-stat">{report.counts[severity]}</dd>
              </div>
            ))}
          </dl>
        </Panel>

        <Panel className="flex flex-col gap-4">
          <Heading level={2}>Scanners</Heading>
          <ul aria-label="Scanner results" className="ss-grid-scanners ss-list">
            {SCANNER_ORDER.map((scanner) => {
              const reason = failures[scanner];
              return (
                <ScannerCard
                  key={scanner}
                  scanner={scanner}
                  state={report.scanner_states[scanner] ?? "not_run"}
                  reason={reason}
                  action={
                    reason ? (
                      isGithub ? (
                        <button
                          type="button"
                          className="ss-btn ss-btn-quiet ss-btn-sm"
                          onClick={() => onRescan(report.id)}
                        >
                          Retry
                        </button>
                      ) : (
                        <span className="ss-help">
                          {planted
                            ? "This scan cannot be repeated. Press “Try a vulnerable app” on Home to generate a fresh one."
                            : "An uploaded ZIP cannot be fetched again, so upload it again to retry."}
                        </span>
                      )
                    ) : undefined
                  }
                />
              );
            })}
          </ul>
        </Panel>
      </div>
    </div>
  );
}

/* ---------------------------------------------------------- finding card */

type CardProps = {
  finding: Finding;
  planted: boolean;
  noticePending: boolean;
  onFixResult: () => void;
  onInspect: (findingId: string) => void;
  onOpenFinding: (findingId: string) => void;
  onLoggedOut: () => void;
};

/**
 * One finding.
 *
 * The whole card opens the full finding screen, where the prompt, the story
 * and the fix tools have the whole page. “Preview” beside it opens the side
 * panel instead, so a reader scanning a long list can look at a finding
 * without losing their place.
 */
function FindingCard({
  finding,
  planted,
  noticePending,
  onFixResult,
  onInspect,
  onOpenFinding,
  onLoggedOut,
}: CardProps) {
  return (
    <div className="ss-panel-2 flex flex-col gap-3">
      <button
        type="button"
        className="ss-finding-row"
        onClick={() => onOpenFinding(finding.id)}
      >
        <span className="ss-row">
          <SeverityBadge severity={finding.severity} />
          <ScannerBadge scanner={finding.scanner} />
          <FileKindBadge kind={finding.file_kind} />
          <span className="ss-mono ss-muted break-all">
            {finding.file} · line {finding.line}
          </span>
        </span>
        <span style={{ fontWeight: 600 }}>{finding.rule}</span>
        {planted && <PlantedTag />}
        <CodeText>{snippetCode(finding.masked_snippet)}</CodeText>
        <span
          className="ss-row"
          style={{ color: "var(--ss-accent)", fontSize: "var(--ss-text-sm)" }}
        >
          Open finding →
        </span>
      </button>

      <div className="ss-row">
        <Button variant="ghost" size="sm" onClick={() => onInspect(finding.id)} icon="search">
          Preview
        </Button>
        {/*
          One agent per finding. It works on ShipSafe's copy only, and a
          failure offers the copy-prompt route instead of leaving the reader
          with nothing.
        */}
        <FixAgent
          findingId={finding.id}
          compact
          disabled={noticePending}
          disabledReason="Read and accept the Gemini free-tier notice on a finding before using Fix with AI."
          onResult={onFixResult}
          onLoggedOut={onLoggedOut}
          fallback={
            <Button variant="quiet" size="sm" onClick={() => onOpenFinding(finding.id)}>
              Open the finding to copy the prompt instead
            </Button>
          }
        />
      </div>
    </div>
  );
}

function PlantedTag() {
  return (
    <span
      style={{
        color: "var(--ss-amber)",
        fontSize: "var(--ss-text-sm)",
        fontWeight: 600,
      }}
    >
      Planted flaw
    </span>
  );
}

/* ------------------------------------------------------------- fix first */

/**
 * The three findings most worth acting on, as compact cards.
 *
 * The short list stays flat, so a lower severity finding can never sit above a
 * higher one.
 */
function FixFirst({
  findings,
  planted,
  noticePending,
  onFixResult,
  onInspect,
  onOpenFinding,
  onLoggedOut,
}: {
  findings: Finding[];
  planted: boolean;
  noticePending: boolean;
  onFixResult: () => void;
  onInspect: (findingId: string) => void;
  onOpenFinding: (findingId: string) => void;
  onLoggedOut: () => void;
}) {
  if (findings.length === 0) return null;
  return (
    <Panel className="flex flex-col gap-4">
      <div className="flex flex-col gap-1">
        <Heading level={2}>
          {planted ? "Planted flaws to look at first" : "Fix these first"}
        </Heading>
        <p className="ss-body-2">
          {planted
            ? "The planted flaws ShipSafe wrote into its own demo app, worst severity first. They are examples, not problems in your code."
            : "The findings most worth acting on: worst severity first, and inside one severity a leaked secret or a package missing from the public registry comes before anything else."}
        </p>
      </div>
      <ul
        aria-label={planted ? "Planted flaws, worst first" : "Fix these first"}
        className="ss-list"
      >
        {findings.map((finding) => (
          <li key={finding.id}>
            <FindingCard
              finding={finding}
              planted={planted}
              noticePending={noticePending}
              onFixResult={onFixResult}
              onInspect={onInspect}
              onOpenFinding={onOpenFinding}
              onLoggedOut={onLoggedOut}
            />
          </li>
        ))}
      </ul>
    </Panel>
  );
}

/* ---------------------------------------------------------- all findings */

/**
 * Every finding that is not in the short list above, searchable and
 * filterable, grouped by the file it is in, and paged.
 *
 * A filter narrows this list only. The counts above always cover the whole
 * scan, and no finding is hidden, moved or made less severe. A page holds
 * findings, not files, so a group can continue on the next page.
 */
function AllFindings({
  findings,
  total,
  planted,
  noticePending,
  onFixResult,
  onInspect,
  onOpenFinding,
  onLoggedOut,
}: {
  findings: Finding[];
  /** The number of findings in the whole scan, for the filter summary. */
  total: number;
  planted: boolean;
  noticePending: boolean;
  onFixResult: () => void;
  onInspect: (findingId: string) => void;
  onOpenFinding: (findingId: string) => void;
  onLoggedOut: () => void;
}) {
  const [filters, setFilters] = useState<FindingFilters>(NO_FILTERS);
  const [page, setPage] = useState(1);

  // A new filter always starts at the first page, so the reader is never left
  // on a page that no longer exists.
  //
  // Only the filter is watched. The findings array is rebuilt on every render
  // of the report, so watching it would send the reader back to page 1 each
  // time anything above changed - including the moment a fix finished. A list
  // that shrinks instead leaves the page number alone and `paginate` clamps
  // it, so the reader keeps their place.
  useEffect(() => {
    setPage(1);
  }, [filters]);

  const matching = filterFindings(findings, filters);
  const windowed = paginate(matching, page, PAGE_SIZE);
  const testOrExample = countInTestOrExample(matching);
  const groups = groupByFile(windowed.items);
  const label = planted ? "All other planted flaws" : "All other findings";

  return (
    <Panel className="flex flex-col gap-4">
      <div className="flex flex-col gap-1">
        <Heading level={2}>{label}</Heading>
        <p className="ss-body-2">
          Every other finding of this scan, grouped by the file it is in. A
          filter narrows this list only: the counts above always cover the whole
          scan of {total} finding{total === 1 ? "" : "s"}, and no finding is
          hidden or made less severe.
        </p>
      </div>

      <FilterBar
        filters={filters}
        onChange={setFilters}
        matching={matching.length}
        total={findings.length}
      />

      {testOrExample > 0 && (
        <p className="ss-help">
          {testOrExample} of the {matching.length} findings shown sit in a file
          that looks like test or example data. They are labelled, not removed.
        </p>
      )}

      {matching.length === 0 ? (
        <p className="ss-body-2">
          No finding matches these filters. This scan still reported {total}{" "}
          finding{total === 1 ? "" : "s"}.
        </p>
      ) : (
        <div role="list" aria-label={label} className="ss-list">
          {groups.map((group) => (
            <div key={group.file} role="group" aria-label={group.file}>
              <FileGroupHeader group={group} />
              <ul className="ss-list">
                {group.findings.map((finding) => (
                  <li key={finding.id}>
                    <FindingCard
                      finding={finding}
                      planted={planted}
                      noticePending={noticePending}
                      onFixResult={onFixResult}
                      onInspect={onInspect}
                      onOpenFinding={onOpenFinding}
                      onLoggedOut={onLoggedOut}
                    />
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      )}

      {windowed.pages > 1 && (
        <div className="ss-row" style={{ justifyContent: "space-between" }}>
          <span className="ss-help">
            Showing {windowed.from}–{windowed.to} of {windowed.total} findings
          </span>
          <div className="ss-row">
            <Button
              variant="quiet"
              size="sm"
              onClick={() => setPage((value) => Math.max(1, value - 1))}
              disabled={windowed.page <= 1}
              icon="arrow-left"
            >
              Previous
            </Button>
            <span className="ss-help">
              Page {windowed.page} of {windowed.pages}
            </span>
            <Button
              variant="quiet"
              size="sm"
              onClick={() => setPage((value) => Math.min(windowed.pages, value + 1))}
              disabled={windowed.page >= windowed.pages}
            >
              Next
            </Button>
          </div>
        </div>
      )}
    </Panel>
  );
}

function FileGroupHeader({ group }: { group: FileGroup }) {
  return (
    <div className="ss-row mb-2">
      <SeverityBadge severity={group.severity} />
      <FileKindBadge kind={group.fileKind} />
      <span className="ss-badge ss-badge-neutral">
        {group.findings.length} finding{group.findings.length === 1 ? "" : "s"}
      </span>
      <span className="ss-mono break-all">{group.file}</span>
    </div>
  );
}

function FilterBar({
  filters,
  onChange,
  matching,
  total,
}: {
  filters: FindingFilters;
  onChange: (next: FindingFilters) => void;
  matching: number;
  total: number;
}) {
  return (
    <div className="ss-panel-2 flex flex-col gap-3">
      <div className="ss-grid-2">
        <div className="flex flex-col gap-2">
          <label className="ss-label" htmlFor="finding-search">
            Search
          </label>
          <input
            id="finding-search"
            type="search"
            placeholder="Path, rule or masked line"
            value={filters.query}
            onChange={(event) => onChange({ ...filters, query: event.target.value })}
            className="ss-input"
          />
        </div>
        <div className="flex flex-col gap-2">
          <label className="ss-label" htmlFor="finding-severity">
            Severity
          </label>
          <select
            id="finding-severity"
            className="ss-select"
            value={filters.severity}
            onChange={(event) =>
              onChange({
                ...filters,
                severity: event.target.value as FindingFilters["severity"],
              })
            }
          >
            <option value="all">All severities</option>
            {SEVERITY_ORDER.map((severity) => (
              <option key={severity} value={severity}>
                {SEVERITY_LABEL[severity]}
              </option>
            ))}
          </select>
        </div>
        <div className="flex flex-col gap-2">
          <label className="ss-label" htmlFor="finding-scanner">
            Scanner
          </label>
          <select
            id="finding-scanner"
            className="ss-select"
            value={filters.scanner}
            onChange={(event) =>
              onChange({
                ...filters,
                scanner: event.target.value as FindingFilters["scanner"],
              })
            }
          >
            <option value="all">All scanners</option>
            {SCANNER_ORDER.map((scanner) => (
              <option key={scanner} value={scanner}>
                {SCANNER_LABEL[scanner]}
              </option>
            ))}
          </select>
        </div>
      </div>
      <div className="ss-row" style={{ justifyContent: "space-between" }}>
        <span className="ss-help" aria-live="polite">
          {isFiltered(filters)
            ? `${matching} of ${total} findings match`
            : `${total} finding${total === 1 ? "" : "s"}`}
        </span>
        {isFiltered(filters) && (
          <Button variant="ghost" size="sm" onClick={() => onChange(NO_FILTERS)}>
            Clear filters
          </Button>
        )}
      </div>
    </div>
  );
}

/* ----------------------------------------------------------------- notes */

function NotesPanel({ report }: { report: ScanReport }) {
  if (report.notes.length === 0) return null;
  return (
    <Panel className="flex flex-col gap-3">
      <Heading level={2}>Notes</Heading>
      <ul className="ss-bullets">
        {report.notes.map((note) => (
          <li key={note}>{note}</li>
        ))}
      </ul>
      <p className="ss-help">
        These notes explain what was not checked. The four scanners only cover
        what each one looks at.
      </p>
    </Panel>
  );
}

/* ---------------------------------------------------------------- drawer */

/**
 * The side panel for one finding.
 *
 * It is a real dialog: focus moves into it, Escape closes it, and the page
 * behind it stays where it was.
 */
function FindingDrawer({
  finding,
  noticePending,
  onFixResult,
  onClose,
  onOpenFull,
  onLoggedOut,
}: {
  finding: Finding;
  noticePending: boolean;
  onFixResult: () => void;
  onClose: () => void;
  onOpenFull: () => void;
  onLoggedOut: () => void;
}) {
  const close = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    close.current?.focus();
  }, []);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const detail = snippetDetail(finding.masked_snippet);

  return (
    <>
      <div className="ss-drawer-backdrop" onClick={onClose} aria-hidden="true" />
      <div
        className="ss-drawer ss-enter"
        role="dialog"
        aria-modal="true"
        aria-label={`Finding in ${finding.file}`}
      >
        <div className="ss-row" style={{ justifyContent: "space-between" }}>
          <span className="ss-eyebrow">Finding</span>
          <button
            ref={close}
            type="button"
            className="ss-btn ss-btn-ghost ss-btn-sm"
            onClick={onClose}
          >
            <Icon name="cross" />
            Close
          </button>
        </div>

        <div className="flex flex-col gap-3">
          <div className="ss-row">
            <SeverityBadge severity={finding.severity} />
            <ScannerBadge scanner={finding.scanner} />
            <FileKindBadge kind={finding.file_kind} />
          </div>
          <Heading level={2}>{finding.rule}</Heading>
          <p className="ss-mono ss-muted break-all">
            {finding.file} · line {finding.line}
          </p>
        </div>

        <div className="flex flex-col gap-2">
          <Heading level={3}>The line</Heading>
          <CodeText>{snippetCode(finding.masked_snippet)}</CodeText>
          {detail && <p className="ss-body-2">{detail}</p>}
          <p className="ss-help">
            Any secret on this line is replaced with [REDACTED]. The text above
            is shown as plain text and is never run.
          </p>
        </div>

        <FindingDetail
          findingId={finding.id}
          finding={finding}
          disabled={noticePending}
          onFixResult={onFixResult}
          disabledReason="Read and accept the Gemini free-tier notice on a finding before using Fix with AI."
          agentFallback={
            <Button variant="quiet" size="sm" onClick={onOpenFull}>
              Open the finding to copy the prompt instead
            </Button>
          }
          onLoggedOut={onLoggedOut}
        />

        <div className="ss-row">
          <Button variant="quiet" size="sm" onClick={onOpenFull}>
            Open the full finding screen
          </Button>
        </div>
      </div>
    </>
  );
}
