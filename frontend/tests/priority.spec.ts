import { expect, test } from "@playwright/test";
import type { Finding, ScannerName, Severity } from "../src/api";
import {
  LIGHTS,
  LIGHT_ICON,
  LIGHT_TEXT,
  MAX_FIX_FIRST,
  countInTestOrExample,
  groupRepeatedFindings,
  isLeakedSecret,
  isMissingPackage,
  splitFixFirst,
  verdictLight,
} from "../src/priority";

/**
 * Unit checks of the Report screen's own rules. No browser and no backend:
 * these run the pure functions directly.
 */

let counter = 0;

function finding(
  severity: Severity,
  scanner: ScannerName,
  rule: string,
): Finding {
  counter += 1;
  return {
    id: `f${counter}`,
    scanner,
    rule,
    severity,
    file: `app/file${counter}.py`,
    line: counter,
    masked_snippet: "[REDACTED]",
    fingerprint: `fp${counter}`,
  };
}

test("every verdict maps to exactly one lamp", () => {
  expect(verdictLight("Do not ship")).toBe("red");
  expect(verdictLight("Review before shipping")).toBe("amber");
  expect(verdictLight("No known issues found")).toBe("green");
  expect(verdictLight("Scan incomplete")).toBe("grey");
});

test("an unknown verdict is grey, never green", () => {
  for (const verdict of ["", "All good", "Secure", "safe", "undefined"]) {
    expect(verdictLight(verdict)).toBe("grey");
  }
});

test("every lamp has a word and an icon, so colour is never the only signal", () => {
  for (const light of LIGHTS) {
    expect(LIGHT_TEXT[light].length).toBeGreaterThan(0);
    expect(LIGHT_ICON[light].length).toBeGreaterThan(0);
  }
  expect(LIGHT_TEXT.green).toBe("No known issues found");
  const wording = Object.values(LIGHT_TEXT).join(" ").toLowerCase();
  expect(wording).not.toContain("safe");
  expect(wording).not.toContain("secure");
});

test("a leaked secret and a missing package are recognised", () => {
  expect(isLeakedSecret(finding("high", "secrets", "aws-access-key-id"))).toBe(true);
  expect(isLeakedSecret(finding("high", "risky_code", "python-eval-exec"))).toBe(false);
  expect(isMissingPackage(finding("high", "packages", "package-not-found"))).toBe(true);
  expect(isMissingPackage(finding("medium", "packages", "package-install-script"))).toBe(false);
});

test("severity decides first, leaked secrets and missing packages next", () => {
  const lowSecret = finding("low", "secrets", "hardcoded-secret");
  const highRisky = finding("high", "risky_code", "python-subprocess-shell-true");
  const mediumMissing = finding("medium", "packages", "package-not-found");
  const mediumOther = finding("medium", "packages", "package-install-script");
  const { first, rest } = splitFixFirst([lowSecret, highRisky, mediumMissing, mediumOther]);

  expect(first.map((item) => item.id)).toEqual([
    highRisky.id,
    mediumMissing.id,
    mediumOther.id,
  ]);
  // The low secret is worst-looking by class but lowest by severity, so it is
  // not promoted above a medium finding.
  expect(rest.map((item) => item.id)).toEqual([lowSecret.id]);
});

test("inside one severity a leaked secret comes before other findings", () => {
  const highOther = finding("high", "risky_code", "python-eval-exec");
  const highSecret = finding("high", "secrets", "aws-access-key-id");
  const { first } = splitFixFirst([highOther, highSecret]);
  expect(first.map((item) => item.id)).toEqual([highSecret.id, highOther.id]);
});

test("fix-first never holds more than three findings", () => {
  const findings = Array.from({ length: 9 }, () =>
    finding("medium", "risky_code", "python-eval-exec"),
  );
  const { first, rest } = splitFixFirst(findings);
  expect(first).toHaveLength(MAX_FIX_FIRST);
  expect(rest).toHaveLength(9 - MAX_FIX_FIRST);
});

test("every finding appears once, either in the short list or below it", () => {
  const findings = [
    finding("critical", "secrets", "private-key-block"),
    finding("high", "packages", "package-not-found"),
    finding("medium", "risky_code", "python-eval-exec"),
    finding("low", "packages", "package-very-new"),
  ];
  const { first, rest } = splitFixFirst(findings);
  const seen = [...first, ...rest].map((item) => item.id).sort();
  expect(seen).toEqual(findings.map((item) => item.id).sort());
});

test("the input list is never reordered or modified in place", () => {
  const findings = [
    finding("low", "risky_code", "python-eval-exec"),
    finding("critical", "secrets", "private-key-block"),
  ];
  const before = findings.map((item) => item.id);
  splitFixFirst(findings);
  expect(findings.map((item) => item.id)).toEqual(before);
});

test("an empty scan produces two empty lists", () => {
  expect(splitFixFirst([])).toEqual({ first: [], rest: [] });
});

// --- Grouping repeated findings --------------------------------------------

function at(
  severity: Severity,
  scanner: ScannerName,
  rule: string,
  file: string,
  line: number,
  fileKind?: "test" | "example" | "source",
): Finding {
  counter += 1;
  return {
    id: `g${counter}`,
    scanner,
    rule,
    severity,
    file,
    line,
    masked_snippet: "[REDACTED]",
    fingerprint: `gfp${counter}`,
    file_kind: fileKind,
  };
}

test("the same rule in the same file becomes one group", () => {
  const groups = groupRepeatedFindings([
    at("high", "risky_code", "js-shell-command", "src/a.ts", 1),
    at("high", "risky_code", "js-shell-command", "src/a.ts", 9),
    at("high", "risky_code", "js-shell-command", "src/a.ts", 17),
  ]);
  expect(groups).toHaveLength(1);
  expect(groups[0].findings).toHaveLength(3);
  expect(groups[0].file).toBe("src/a.ts");
});

test("the same rule in different files stays separate", () => {
  const groups = groupRepeatedFindings([
    at("high", "risky_code", "js-shell-command", "src/a.ts", 1),
    at("high", "risky_code", "js-shell-command", "src/b.ts", 1),
  ]);
  expect(groups).toHaveLength(2);
});

test("grouping never drops a finding", () => {
  const findings = [
    at("high", "risky_code", "js-shell-command", "src/a.ts", 1),
    at("high", "risky_code", "js-shell-command", "src/a.ts", 2),
    at("critical", "secrets", "private-key-block", "src/b.ts", 3),
    at("low", "packages", "package-very-new", "package.json", 4),
  ];
  const grouped = groupRepeatedFindings(findings).flatMap((group) => group.findings);
  expect(grouped.map((item) => item.id).sort()).toEqual(
    findings.map((item) => item.id).sort(),
  );
});

test("the worst severity is always the first group", () => {
  const groups = groupRepeatedFindings([
    at("low", "packages", "package-very-new", "package.json", 1),
    at("critical", "secrets", "private-key-block", "src/b.ts", 1),
    at("high", "risky_code", "js-shell-command", "src/a.ts", 1),
  ]);
  expect(groups.map((group) => group.severity)).toEqual(["critical", "high", "low"]);
});

test("inside one severity the biggest group comes first", () => {
  const groups = groupRepeatedFindings([
    at("high", "risky_code", "js-shell-command", "src/a.ts", 1),
    at("high", "risky_code", "js-eval", "src/b.ts", 1),
    at("high", "risky_code", "js-eval", "src/b.ts", 2),
    at("high", "risky_code", "js-eval", "src/b.ts", 3),
  ]);
  expect(groups[0].file).toBe("src/b.ts");
  expect(groups[0].findings).toHaveLength(3);
});

test("a group carries the file kind the server gave it", () => {
  const groups = groupRepeatedFindings([
    at("high", "secrets", "aws-access-key-id", "corpus.ts", 1, "example"),
    at("high", "secrets", "aws-access-key-id", "corpus.ts", 2, "example"),
  ]);
  expect(groups[0].fileKind).toBe("example");
});

test("test and example findings are counted without being hidden", () => {
  const findings = [
    at("high", "secrets", "aws-access-key-id", "corpus.ts", 1, "example"),
    at("high", "secrets", "aws-access-key-id", "a.test.ts", 2, "test"),
    at("high", "secrets", "aws-access-key-id", "src/config.ts", 3, "source"),
    at("high", "secrets", "aws-access-key-id", "src/other.ts", 4),
  ];
  expect(countInTestOrExample(findings)).toBe(2);
  // Nothing was filtered out.
  expect(groupRepeatedFindings(findings).flatMap((g) => g.findings)).toHaveLength(4);
});
