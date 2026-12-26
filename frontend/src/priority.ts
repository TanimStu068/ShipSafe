/**
 * Pure rules for the Report screen: which traffic light a verdict gets, and
 * which findings are worth fixing first.
 *
 * Kept free of React and of the network so the rules can be tested on their
 * own, without a backend.
 */

import type { Finding, ScannerName, Severity } from "./api";

export type Light = "red" | "amber" | "green" | "grey";

/** Worst first, so a list reads in the order that matters. */
export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

/** The lamps, in the order a traffic light shows them. */
export const LIGHTS: Light[] = ["red", "amber", "green", "grey"];

export const LIGHT_COLOUR: Record<Light, string> = {
  red: "#F0616D",
  amber: "#F2B84B",
  green: "#46C08A",
  grey: "#9FB0CC",
};

export const LIGHT_NAME: Record<Light, string> = {
  red: "Red",
  amber: "Amber",
  green: "Green",
  grey: "Grey",
};

/**
 * The lamp for a verdict. Anything that is not one of the three known
 * "finished" verdicts is grey: an unrecognised verdict must never be shown as
 * green, so an unknown value fails closed to "incomplete".
 */
export function verdictLight(verdict: string): Light {
  if (verdict === "Do not ship") return "red";
  if (verdict === "Review before shipping") return "amber";
  if (verdict === "No known issues found") return "green";
  return "grey";
}

/** An icon for each lamp, so the verdict never relies on colour alone. */
export const LIGHT_ICON: Record<Light, string> = {
  red: "✕",
  amber: "!",
  green: "✓",
  grey: "…",
};

/** What the lamp says, in ShipSafe's own words. Never "safe" or "secure". */
export const LIGHT_TEXT: Record<Light, string> = {
  red: "Do not ship",
  amber: "Review before shipping",
  green: "No known issues found",
  grey: "Scan incomplete",
};

/** A secret found in the code: the value is already out of the file. */
export function isLeakedSecret(finding: Finding): boolean {
  return finding.scanner === "secrets";
}

/**
 * A package that is not on the public registry. It may be private or
 * misspelled; ShipSafe does not claim more than that.
 */
export function isMissingPackage(finding: Finding): boolean {
  return finding.scanner === "packages" && finding.rule === "package-not-found";
}

/**
 * Sort key for "Fix these first".
 *
 * Severity decides first, so a critical finding is never pushed below a low
 * one. Inside one severity, a leaked secret or a missing package comes before
 * anything else, because both are about something already exposed or already
 * broken rather than about a pattern that could be improved.
 */
export function fixFirstRank(finding: Finding): number {
  return isLeakedSecret(finding) || isMissingPackage(finding) ? 0 : 1;
}

/**
 * Order findings for the "Fix these first" list, keeping the report's own
 * order for findings that tie. The input is not modified.
 */
export function sortForFixFirst(findings: Finding[]): Finding[] {
  return findings
    .map((finding, index) => ({ finding, index }))
    .sort((left, right) => {
      const bySeverity =
        SEVERITY_RANK[left.finding.severity] - SEVERITY_RANK[right.finding.severity];
      if (bySeverity !== 0) return bySeverity;
      const byClass = fixFirstRank(left.finding) - fixFirstRank(right.finding);
      if (byClass !== 0) return byClass;
      return left.index - right.index;
    })
    .map((entry) => entry.finding);
}

export const MAX_FIX_FIRST = 3;

/**
 * Split findings into the few worth fixing first and everything else. The
 * "first" list is never longer than `max`; the rest keeps its original order.
 */
export function splitFixFirst(
  findings: Finding[],
  max: number = MAX_FIX_FIRST,
): { first: Finding[]; rest: Finding[] } {
  const ordered = sortForFixFirst(findings);
  const chosen = ordered.slice(0, Math.max(0, max));
  const chosenIds = new Set(chosen.map((finding) => finding.id));
  return {
    first: chosen,
    rest: findings.filter((finding) => !chosenIds.has(finding.id)),
  };
}

export type FindingGroup = {
  /** A stable key for the group: the rule, the file and the severity. */
  key: string;
  rule: string;
  scanner: Finding["scanner"];
  severity: Severity;
  file: string;
  /** What the file looks like, when the server labelled it. */
  fileKind: Finding["file_kind"];
  /** Every finding in the group, worst-first as the server ordered them. */
  findings: Finding[];
};

/**
 * Group findings that repeat the same rule in the same file.
 *
 * A file that calls a shell 30 times is one thing to fix, not 30 separate
 * things. Grouping only changes how the list is presented: every finding is
 * still present, still counted and still at its own severity, so nothing is
 * hidden by grouping.
 *
 * Groups are ordered worst severity first, then by how many findings they
 * hold, so the biggest repeated problem is at the top.
 */
export function groupRepeatedFindings(findings: Finding[]): FindingGroup[] {
  const groups = new Map<string, FindingGroup>();
  for (const finding of findings) {
    const key = `${finding.severity}|${finding.scanner}|${finding.rule}|${finding.file}`;
    const existing = groups.get(key);
    if (existing) {
      existing.findings.push(finding);
      continue;
    }
    groups.set(key, {
      key,
      rule: finding.rule,
      scanner: finding.scanner,
      severity: finding.severity,
      file: finding.file,
      fileKind: finding.file_kind,
      findings: [finding],
    });
  }
  return [...groups.values()].sort((left, right) => {
    const bySeverity =
      SEVERITY_RANK[left.severity] - SEVERITY_RANK[right.severity];
    if (bySeverity !== 0) return bySeverity;
    const byCount = right.findings.length - left.findings.length;
    if (byCount !== 0) return byCount;
    return left.file.localeCompare(right.file);
  });
}

/** How many findings sit in a file the server labelled as test or example. */
export function countInTestOrExample(findings: Finding[]): number {
  return findings.filter(
    (finding) =>
      finding.file_kind === "test" || finding.file_kind === "example",
  ).length;
}

// --- The "All findings" list: search, filters, grouping by file, pages ------

export type SeverityFilter = Severity | "all";
export type ScannerFilter = ScannerName | "all";

export type FindingFilters = {
  /** Free text, matched against the file, the rule and the masked line. */
  query: string;
  severity: SeverityFilter;
  scanner: ScannerFilter;
};

export const NO_FILTERS: FindingFilters = { query: "", severity: "all", scanner: "all" };

export function isFiltered(filters: FindingFilters): boolean {
  return (
    filters.query.trim() !== "" ||
    filters.severity !== "all" ||
    filters.scanner !== "all"
  );
}

/**
 * Keep only the findings the reader asked to see.
 *
 * Filtering only narrows what is on screen. It never changes a severity, a
 * verdict or a count: the summary above the list always counts the whole scan.
 */
export function filterFindings(
  findings: Finding[],
  filters: FindingFilters,
): Finding[] {
  const query = filters.query.trim().toLowerCase();
  return findings.filter((finding) => {
    if (filters.severity !== "all" && finding.severity !== filters.severity) {
      return false;
    }
    if (filters.scanner !== "all" && finding.scanner !== filters.scanner) {
      return false;
    }
    if (query === "") return true;
    return (
      finding.file.toLowerCase().includes(query) ||
      finding.rule.toLowerCase().includes(query) ||
      finding.masked_snippet.toLowerCase().includes(query)
    );
  });
}

export type FileGroup = {
  /** The path, which is the key. */
  file: string;
  /** The worst severity in the file, so the list still reads worst first. */
  severity: Severity;
  fileKind: Finding["file_kind"];
  /** Every finding in the file, worst severity first, then by line. */
  findings: Finding[];
};

/**
 * Group findings by the file they are in.
 *
 * A file with thirty findings is one place to look, not thirty separate
 * places. Nothing is dropped: every finding stays in its group, at its own
 * severity, and the group is ordered by its worst severity.
 */
export function groupByFile(findings: Finding[]): FileGroup[] {
  const groups = new Map<string, FileGroup>();
  for (const finding of findings) {
    const existing = groups.get(finding.file);
    if (existing) {
      existing.findings.push(finding);
      if (SEVERITY_RANK[finding.severity] < SEVERITY_RANK[existing.severity]) {
        existing.severity = finding.severity;
      }
      continue;
    }
    groups.set(finding.file, {
      file: finding.file,
      severity: finding.severity,
      fileKind: finding.file_kind,
      findings: [finding],
    });
  }
  for (const group of groups.values()) {
    group.findings.sort((left, right) => {
      const bySeverity = SEVERITY_RANK[left.severity] - SEVERITY_RANK[right.severity];
      if (bySeverity !== 0) return bySeverity;
      return left.line - right.line;
    });
  }
  return [...groups.values()].sort((left, right) => {
    const bySeverity = SEVERITY_RANK[left.severity] - SEVERITY_RANK[right.severity];
    if (bySeverity !== 0) return bySeverity;
    const byCount = right.findings.length - left.findings.length;
    if (byCount !== 0) return byCount;
    return left.file.localeCompare(right.file);
  });
}

export const PAGE_SIZE = 10;

export type Page<T> = {
  items: T[];
  /** 1-based page number, clamped so an empty or short list still has one. */
  page: number;
  pages: number;
  from: number;
  to: number;
  total: number;
};

/**
 * One page of a list. A page number outside the range is clamped rather than
 * refused, so a filter that shrinks the list can never leave the reader on a
 * page that no longer exists.
 */
export function paginate<T>(items: T[], page: number, size: number = PAGE_SIZE): Page<T> {
  const total = items.length;
  const pages = Math.max(1, Math.ceil(total / size));
  const current = Math.min(Math.max(1, Math.trunc(page) || 1), pages);
  const start = (current - 1) * size;
  const slice = items.slice(start, start + size);
  return {
    items: slice,
    page: current,
    pages,
    from: total === 0 ? 0 : start + 1,
    to: start + slice.length,
    total,
  };
}
