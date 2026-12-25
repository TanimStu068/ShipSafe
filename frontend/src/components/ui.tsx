/** Small shared pieces: state blocks and badges. Colours are blueprint section 6. */

import type { ReactNode } from "react";
import type {
  FileKind,
  JobState,
  ScannerName,
  ScannerState,
  Severity,
} from "../api";

/** Colours used across the app, named after the blueprint. */
export const COLOUR = {
  navy: "#0B1220",
  panel: "#131D31",
  text: "#EAF0FA",
  muted: "#9FB0CC",
  accent: "#4F9CF9",
  red: "#F0616D",
  amber: "#F2B84B",
  green: "#46C08A",
  line: "#22304D",
} as const;

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
};

/** Worst first, so a list of counts reads in the order that matters. */
export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low"];

export const SEVERITY_COLOUR: Record<Severity, string> = {
  critical: COLOUR.red,
  high: COLOUR.red,
  medium: COLOUR.amber,
  low: COLOUR.accent,
};

export const SCANNER_LABEL: Record<ScannerName, string> = {
  secrets: "Secrets",
  packages: "Packages",
  vulnerabilities: "Known vulnerabilities",
  risky_code: "Risky code",
};

export const SCANNER_ORDER: ScannerName[] = [
  "secrets",
  "packages",
  "vulnerabilities",
  "risky_code",
];

/** What each verdict means, in ShipSafe's own words. Never "safe" or "secure". */
export const VERDICT_HELP: Record<string, string> = {
  "Do not ship": "At least one critical or high finding was found.",
  "Review before shipping": "Only medium or low findings were found.",
  "No known issues found":
    "Every scanner finished and found nothing. This only covers what ShipSafe checks.",
  "Scan incomplete":
    "A scanner did not finish or files were skipped, so this scan does not cover everything.",
};

export function verdictColour(verdict: string): string {
  if (verdict === "Do not ship") return COLOUR.red;
  if (verdict === "Review before shipping") return COLOUR.amber;
  if (verdict === "No known issues found") return COLOUR.green;
  return COLOUR.amber;
}

export function verdictIcon(verdict: string): string {
  if (verdict === "Do not ship") return "✕";
  if (verdict === "Review before shipping") return "!";
  if (verdict === "No known issues found") return "✓";
  return "…";
}

export function Panel({
  children,
  className = "",
  id,
}: {
  children: ReactNode;
  className?: string;
  id?: string;
}) {
  return (
    <section id={id} className={`panel p-5 sm:p-6 ${className}`}>
      {children}
    </section>
  );
}

export function Heading({
  children,
  level = 2,
}: {
  children: ReactNode;
  level?: 1 | 2 | 3;
}) {
  const size =
    level === 1 ? "text-3xl sm:text-4xl" : level === 2 ? "text-2xl" : "text-xl";
  const Tag = level === 1 ? "h1" : level === 2 ? "h2" : "h3";
  return <Tag className={`${size} font-bold tracking-tight`}>{children}</Tag>;
}

export function Button({
  children,
  onClick,
  disabled = false,
  variant = "primary",
  type = "button",
}: {
  children: ReactNode;
  onClick?: () => void;
  disabled?: boolean;
  variant?: "primary" | "quiet";
  type?: "button" | "submit";
}) {
  const base =
    "rounded-lg px-5 py-3 font-semibold transition disabled:opacity-60 disabled:cursor-not-allowed";
  const tone =
    variant === "primary"
      ? "bg-[#4F9CF9] text-[#0B1220] hover:bg-[#74AEFA]"
      : "border border-[#22304D] text-[#EAF0FA] hover:border-[#4F9CF9]";
  return (
    <button
      type={type}
      onClick={onClick}
      disabled={disabled}
      className={`${base} ${tone}`}
    >
      {children}
    </button>
  );
}

/** Shown while a request is in flight. */
export function LoadingBlock({ label }: { label: string }) {
  return (
    <Panel>
      <div className="flex items-center gap-3" role="status" aria-live="polite">
        <span
          aria-hidden="true"
          className="h-5 w-5 animate-spin rounded-full border-2 border-[#4F9CF9] border-t-transparent"
        />
        <span>{label}</span>
      </div>
    </Panel>
  );
}

/** Shown when a request worked but there is nothing to show. */
export function EmptyBlock({
  title,
  detail,
  action,
}: {
  title: string;
  detail: string;
  action?: ReactNode;
}) {
  return (
    <Panel className="flex flex-col items-start gap-3">
      <p aria-hidden="true" className="text-3xl">
        ∅
      </p>
      <Heading level={3}>{title}</Heading>
      <p className="text-[#9FB0CC]">{detail}</p>
      {action}
    </Panel>
  );
}

/** Shown when a request failed. The message is ShipSafe's or the server's own. */
export function ErrorBlock({
  title,
  detail,
  onRetry,
  retryLabel = "Try again",
}: {
  title: string;
  detail: string;
  onRetry?: () => void;
  retryLabel?: string;
}) {
  return (
    <Panel>
      <div role="alert" className="flex flex-col items-start gap-3">
        <p aria-hidden="true" className="text-3xl text-[#F0616D]">
          ⚠
        </p>
        <Heading level={3}>{title}</Heading>
        <p className="text-[#9FB0CC]">{detail}</p>
        {onRetry && <Button onClick={onRetry}>{retryLabel}</Button>}
      </div>
    </Panel>
  );
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  const colour = SEVERITY_COLOUR[severity];
  return (
    <span
      className="inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-sm font-semibold"
      style={{ borderColor: colour, color: colour }}
    >
      <span aria-hidden="true">●</span>
      {SEVERITY_LABEL[severity]}
    </span>
  );
}

export function VerdictBadge({ verdict, large = false }: { verdict: string; large?: boolean }) {
  const colour = verdictColour(verdict);
  return (
    <span
      className={`inline-flex items-center gap-2 rounded-lg border px-3 py-1 font-bold ${
        large ? "text-2xl sm:text-3xl" : "text-base"
      }`}
      style={{ borderColor: colour, color: colour }}
    >
      <span aria-hidden="true">{verdictIcon(verdict)}</span>
      {verdict}
    </span>
  );
}

export function ScannerBadge({ scanner }: { scanner: ScannerName }) {
  return (
    <span className="rounded-md border border-[#22304D] px-2 py-0.5 text-sm text-[#9FB0CC]">
      {SCANNER_LABEL[scanner]}
    </span>
  );
}

/** One scanner's state, with an icon and a word so it never relies on colour. */
export function ScannerStateRow({
  scanner,
  state,
  reason,
  action,
}: {
  scanner: ScannerName;
  state: ScannerState | JobState;
  /** ShipSafe's own one-line reason this scanner did not finish. */
  reason?: string;
  /** What to offer when it failed, such as a Retry button. */
  action?: ReactNode;
}) {
  const view = describeState(state);
  return (
    <li className="flex flex-col gap-2 border-b border-[#22304D] py-3 last:border-b-0">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span>{SCANNER_LABEL[scanner]}</span>
        <span className="font-semibold" style={{ color: view.colour }}>
          <StateIcon icon={view.icon} spinning={view.spinning} />
          {view.label}
        </span>
      </div>
      {reason && (
        <p className="text-sm text-[#9FB0CC]">
          {reason}
          {action && <span className="ml-2 inline-block">{action}</span>}
        </p>
      )}
    </li>
  );
}

/** A label beside a finding saying the file looks like test or example data.
 *
 * The finding stays exactly as it is: this only tells the reader why a
 * repository can report a long list of secrets in a corpus or a test fixture.
 */
export function FileKindBadge({ kind }: { kind?: FileKind }) {
  if (kind !== "test" && kind !== "example") return null;
  return (
    <span className="rounded-md border border-[#22304D] px-2 py-0.5 text-sm text-[#9FB0CC]">
      {kind === "test" ? "Likely test data" : "Likely example data"}
    </span>
  );
}

/** "Results are incomplete", shown next to the verdict when a scanner failed. */
export function IncompleteBadge() {
  return (
    <span
      className="inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-sm font-semibold"
      style={{ borderColor: COLOUR.amber, color: COLOUR.amber }}
    >
      <span aria-hidden="true">!</span>
      Results are incomplete
    </span>
  );
}

/** A small icon that can spin, so "running" is visible without colour. */
export function StateIcon({ icon, spinning }: { icon: string; spinning?: boolean }) {
  return (
    <span
      aria-hidden="true"
      className={`mr-2 inline-block ${spinning ? "ss-spin" : ""}`}
    >
      {icon}
    </span>
  );
}

function describeState(state: ScannerState | JobState): {
  label: string;
  icon: string;
  colour: string;
  spinning?: boolean;
} {
  // "Finished" means the scanner ran to the end. It never means the code is
  // free of problems: the report is what says what was found.
  if (state === "ok" || state === "finished") {
    return { label: "Finished", icon: "✓", colour: COLOUR.green };
  }
  if (state === "incomplete") {
    return { label: "Incomplete", icon: "!", colour: COLOUR.amber };
  }
  if (state === "failed") return { label: "Failed", icon: "✕", colour: COLOUR.red };
  if (state === "running") {
    return { label: "Running", icon: "◌", colour: COLOUR.accent, spinning: true };
  }
  if (state === "waiting") return { label: "Waiting", icon: "·", colour: COLOUR.muted };
  return { label: "Not run", icon: "–", colour: COLOUR.amber };
}

/** A masked snippet, shown as plain text. Never parsed as markup. */
export function CodeText({ children }: { children: string }) {
  return (
    <pre className="overflow-x-auto rounded-lg border border-[#22304D] bg-[#0B1220] p-3 font-mono text-sm leading-relaxed whitespace-pre-wrap break-words">
      <code>{children}</code>
    </pre>
  );
}
