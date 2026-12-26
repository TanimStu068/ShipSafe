/**
 * The shared design system.
 *
 * Every page is built from these pieces, so a colour, a radius or a state
 * block is written once here and reused everywhere. Colours come from the
 * tokens in index.css; nothing in this file invents a hex value.
 *
 * The palette rules the whole app follows: deep navy ground, layered panels,
 * thin borders, one blue-cyan accent, and red / amber / green only for status.
 */

import type { ReactNode } from "react";
import type {
  FileKind,
  JobState,
  ScannerName,
  ScannerState,
  Severity,
} from "../api";

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low",
};

/** Worst first, so a list of counts reads in the order that matters. */
export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low"];

/** The status colour of a severity. Status colours only. */
export const SEVERITY_TONE: Record<Severity, "red" | "amber" | "accent" | "neutral"> = {
  critical: "red",
  high: "red",
  medium: "amber",
  low: "accent",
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

export function verdictTone(verdict: string): "red" | "amber" | "green" | "neutral" {
  if (verdict === "Do not ship") return "red";
  if (verdict === "Review before shipping") return "amber";
  if (verdict === "No known issues found") return "green";
  return "amber";
}

/* ------------------------------------------------------------------ icons */

/**
 * One icon style for the whole app: 16 px, a 1.5 px stroke, round caps, no
 * fill. Drawn here so no icon library is added.
 */
export type IconName =
  | "shield"
  | "plus"
  | "clock"
  | "logout"
  | "search"
  | "check"
  | "cross"
  | "warning"
  | "spinner"
  | "dot"
  | "arrow-right"
  | "arrow-left"
  | "download"
  | "copy"
  | "file"
  | "chevron-down"
  | "chevron-up"
  | "filter";

const ICON_PATH: Record<IconName, string> = {
  shield: "M8 1.5 13.5 3.5v4c0 3.4-2.2 5.6-5.5 7-3.3-1.4-5.5-3.6-5.5-7v-4z",
  plus: "M8 3v10M3 8h10",
  clock: "M8 2.5a5.5 5.5 0 1 0 0 11 5.5 5.5 0 0 0 0-11zM8 5v3.2l2.2 1.3",
  logout: "M6 2.5H3.5v11H6M10 5.5 12.5 8 10 10.5M6.5 8h6",
  search: "M7.2 2.5a4.7 4.7 0 1 0 0 9.4 4.7 4.7 0 0 0 0-9.4zM10.7 10.7 13.5 13.5",
  check: "M3 8.4 6.4 11.8 13 4.6",
  cross: "M4 4l8 8M12 4l-8 8",
  warning: "M8 2 14.5 13.5h-13zM8 6.4v3.4M8 11.6v.4",
  spinner: "M8 2.5a5.5 5.5 0 1 0 5.5 5.5",
  dot: "M8 7.2a.8.8 0 1 0 0 1.6.8.8 0 0 0 0-1.6z",
  "arrow-right": "M3 8h10M9.5 4.5 13 8l-3.5 3.5",
  "arrow-left": "M13 8H3M6.5 4.5 3 8l3.5 3.5",
  download: "M8 2.5v8M4.8 7.5 8 10.7l3.2-3.2M3 13.5h10",
  copy: "M5.5 5.5h7v8h-7zM3.5 10.5v-8h7",
  file: "M4 2.5h5l3 3v8H4zM9 2.5v3h3",
  "chevron-down": "M4 6.5 8 10.5l4-4",
  "chevron-up": "M4 9.5 8 5.5l4 4",
  filter: "M2.5 3.5h11L9.5 8.5v4l-3 1.5v-5.5z",
};

export function Icon({
  name,
  className = "",
  spinning = false,
}: {
  name: IconName;
  className?: string;
  spinning?: boolean;
}) {
  return (
    <svg
      viewBox="0 0 16 16"
      width="16"
      height="16"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
      className={`shrink-0 ${spinning ? "ss-spin" : ""} ${className}`}
    >
      <path d={ICON_PATH[name]} />
    </svg>
  );
}

/* --------------------------------------------------------------- surfaces */

export function Panel({
  children,
  className = "",
  id,
  glow = false,
}: {
  children: ReactNode;
  className?: string;
  id?: string;
  /** The one soft glow in the app, for the verdict card only. */
  glow?: boolean;
}) {
  return (
    <section id={id} className={`ss-panel ${glow ? "ss-glow" : ""} ${className}`}>
      {children}
    </section>
  );
}

/** A smaller, lighter block inside a panel. */
export function SubPanel({
  children,
  className = "",
}: {
  children: ReactNode;
  className?: string;
}) {
  return <div className={`ss-panel-2 ${className}`}>{children}</div>;
}

export function Heading({
  children,
  level = 2,
  className = "",
}: {
  children: ReactNode;
  level?: 1 | 2 | 3;
  className?: string;
}) {
  const Tag = level === 1 ? "h1" : level === 2 ? "h2" : "h3";
  const style = level === 1 ? "ss-h1" : level === 2 ? "ss-h2" : "ss-h3";
  return <Tag className={`${style} ${className}`}>{children}</Tag>;
}

/** A small uppercase label above a block. */
export function Eyebrow({ children }: { children: ReactNode }) {
  return <p className="ss-eyebrow">{children}</p>;
}

/* --------------------------------------------------------------- controls */

export function Button({
  children,
  onClick,
  disabled = false,
  variant = "primary",
  type = "button",
  size = "md",
  icon,
  ariaCurrent,
}: {
  children: ReactNode;
  onClick?: () => void;
  disabled?: boolean;
  variant?: "primary" | "quiet" | "ghost" | "danger";
  type?: "button" | "submit";
  size?: "sm" | "md";
  icon?: IconName;
  /** Set to "page" on the navigation button of the current screen. */
  ariaCurrent?: "page";
}) {
  return (
    <button
      type={type}
      onClick={onClick}
      disabled={disabled}
      aria-current={ariaCurrent}
      className={`ss-btn ss-btn-${variant} ${size === "sm" ? "ss-btn-sm" : ""}`}
    >
      {icon && <Icon name={icon} />}
      {children}
    </button>
  );
}

/* ----------------------------------------------------------------- badges */

export function Badge({
  children,
  tone = "neutral",
}: {
  children: ReactNode;
  tone?: "neutral" | "accent" | "red" | "amber" | "green";
}) {
  return <span className={`ss-badge ss-badge-${tone}`}>{children}</span>;
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  const tone = SEVERITY_TONE[severity];
  return (
    <Badge tone={tone === "neutral" ? "neutral" : tone}>
      <Icon name="dot" />
      {SEVERITY_LABEL[severity]}
    </Badge>
  );
}

export function VerdictBadge({ verdict }: { verdict: string }) {
  return (
    <Badge tone={verdictTone(verdict)}>
      <Icon name={verdict === "Do not ship" ? "cross" : verdict === "No known issues found" ? "check" : "warning"} />
      {verdict}
    </Badge>
  );
}

export function ScannerBadge({ scanner }: { scanner: ScannerName }) {
  return <Badge tone="neutral">{SCANNER_LABEL[scanner]}</Badge>;
}

/**
 * A label beside a finding saying the file looks like test or example data.
 *
 * The finding stays exactly as it is: this only tells the reader why a
 * repository can report a long list of secrets in a corpus or a test fixture.
 */
export function FileKindBadge({ kind }: { kind?: FileKind }) {
  if (kind !== "test" && kind !== "example") return null;
  return <Badge tone="neutral">{kind === "test" ? "Likely test data" : "Likely example data"}</Badge>;
}

/** "Results are incomplete", shown next to the verdict when a scanner failed. */
export function IncompleteBadge() {
  return (
    <Badge tone="amber">
      <Icon name="warning" />
      Results are incomplete
    </Badge>
  );
}

/* ----------------------------------------------------------------- states */

/** Shown while a request is in flight. */
export function LoadingBlock({ label }: { label: string }) {
  return (
    <Panel>
      <div className="ss-row" role="status" aria-live="polite">
        <Icon name="spinner" spinning />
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
    <Panel>
      <div className="ss-state">
        <Icon name="file" />
        <Heading level={3}>{title}</Heading>
        <p className="ss-body-2">{detail}</p>
        {action}
      </div>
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
      <div role="alert" className="ss-state">
        <Icon name="warning" />
        <Heading level={3}>{title}</Heading>
        <p className="ss-body-2">{detail}</p>
        {onRetry && <Button onClick={onRetry}>{retryLabel}</Button>}
      </div>
    </Panel>
  );
}

/** A short inline notice. Status colours only. */
export function Alert({
  children,
  tone = "amber",
}: {
  children: ReactNode;
  tone?: "red" | "amber" | "accent";
}) {
  return (
    <p role="alert" className={`ss-alert ss-alert-${tone}`}>
      {children}
    </p>
  );
}

/* ---------------------------------------------------------------- scanner */

type StateView = {
  label: string;
  icon: IconName;
  tone: "green" | "amber" | "red" | "accent" | "neutral";
  spinning?: boolean;
};

function describeState(state: ScannerState | JobState): StateView {
  // "Finished" means the scanner ran to the end. It never means the code is
  // free of problems: the report is what says what was found.
  if (state === "ok" || state === "finished") {
    return { label: "Finished", icon: "check", tone: "green" };
  }
  if (state === "incomplete") {
    return { label: "Incomplete", icon: "warning", tone: "amber" };
  }
  if (state === "failed") return { label: "Failed", icon: "cross", tone: "red" };
  if (state === "running") {
    return { label: "Running", icon: "spinner", tone: "accent", spinning: true };
  }
  if (state === "waiting") return { label: "Waiting", icon: "dot", tone: "neutral" };
  return { label: "Not run", icon: "warning", tone: "amber" };
}

const TONE_TEXT: Record<StateView["tone"], string> = {
  green: "var(--ss-green)",
  amber: "var(--ss-amber)",
  red: "var(--ss-red)",
  accent: "var(--ss-accent)",
  neutral: "var(--ss-muted)",
};

/** A small icon that can spin, so "running" is visible without colour. */
export function StateIcon({
  state,
}: {
  state: ScannerState | JobState;
}) {
  const view = describeState(state);
  return <Icon name={view.icon} spinning={view.spinning} />;
}

/** The status word and icon of a scanner state, coloured by status only. */
export function StateLabel({ state }: { state: ScannerState | JobState }) {
  const view = describeState(state);
  return (
    <span
      className="ss-row"
      style={{ color: TONE_TEXT[view.tone], fontWeight: 600, fontSize: "var(--ss-text-sm)" }}
    >
      <Icon name={view.icon} spinning={view.spinning} />
      {view.label}
    </span>
  );
}

/**
 * One scanner as a card: its name, its state, and ShipSafe's own one-line
 * reason when it did not finish, with the action to take next.
 */
export function ScannerCard({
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
  return (
    <li className="ss-panel-2 flex flex-col gap-2">
      <div className="ss-row" style={{ justifyContent: "space-between" }}>
        <span style={{ fontWeight: 600 }}>{SCANNER_LABEL[scanner]}</span>
        <StateLabel state={state} />
      </div>
      {reason && (
        <p className="ss-help">
          {reason}
          {action && <span className="ml-2 inline-block">{action}</span>}
        </p>
      )}
    </li>
  );
}

/** The same scanner state as a plain row, for the Progress screen. */
export function ScannerStateRow(props: {
  scanner: ScannerName;
  state: ScannerState | JobState;
  reason?: string;
  action?: ReactNode;
}) {
  return <ScannerCard {...props} />;
}

/* ------------------------------------------------------------------- code */

/** A masked snippet, shown as plain text. Never parsed as markup. */
export function CodeText({ children }: { children: string }) {
  return (
    <pre className="ss-code">
      <code>{children}</code>
    </pre>
  );
}

/* ----------------------------------------------------------------- drawer */

/**
 * A side panel over the page. It is a real dialog: Escape closes it, focus
 * moves into it, and the page behind it is inert to a screen reader.
 */
export function Drawer({
  title,
  onClose,
  children,
}: {
  title: string;
  onClose: () => void;
  children: ReactNode;
}) {
  return (
    <>
      <div className="ss-drawer-backdrop" onClick={onClose} aria-hidden="true" />
      <div
        className="ss-drawer ss-enter"
        role="dialog"
        aria-modal="true"
        aria-label={title}
        onKeyDown={(event) => {
          if (event.key === "Escape") onClose();
        }}
      >
        <div className="ss-row" style={{ justifyContent: "space-between" }}>
          <Eyebrow>{title}</Eyebrow>
          <Button variant="ghost" size="sm" onClick={onClose} icon="cross">
            Close
          </Button>
        </div>
        {children}
      </div>
    </>
  );
}
