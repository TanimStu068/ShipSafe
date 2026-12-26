import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import {
  ApiError,
  getFixAgent,
  getFixOption,
  startFixAgent,
  type AgentJob,
  type AgentStep,
  type FixOption,
  type FixResult,
} from "../api";
import { extraNotes } from "../notes";
import { Button, CodeText, Icon } from "./ui";

/**
 * ``Fix with AI``: one button, a live list of what the agent is doing, and the
 * final diff.
 *
 * Nothing here decides anything. The server runs the agent on its own copy of
 * the code, and the diff is shown only after the rescan proved the finding is
 * gone. A failure is said plainly and leaves the copy-prompt fallback in reach.
 *
 * While the job runs, the list shows what the server has actually reported so
 * far, one line per phase. It is never a timer and never a guess: a phase that
 * has not been reported is not shown. A refused attempt is folded into the
 * phase it belongs to, so a reader sees the phases and not the same refusal
 * three times.
 */
export function FixAgent({
  findingId,
  disabled = false,
  disabledReason = "",
  onLoggedOut,
  onResult,
  fallback,
  compact = false,
}: {
  findingId: string;
  /** Held back while the free-tier notice has not been acknowledged. */
  disabled?: boolean;
  disabledReason?: string;
  onLoggedOut: () => void;
  /** Called once a result arrives, so the caller can reload what it shows. */
  onResult?: (result: FixResult) => void;
  /** Offered when the agent fails, so the reader is never left with nothing. */
  fallback: ReactNode;
  /** Smaller text, for the finding cards on the report. */
  compact?: boolean;
}) {
  const [steps, setSteps] = useState<AgentStep[]>([]);
  const [running, setRunning] = useState(false);
  const [failed, setFailed] = useState<string | null>(null);
  const [result, setResult] = useState<FixResult | null>(null);
  const [reused, setReused] = useState(false);
  // What the server says about this finding before anything is pressed. A
  // finding ShipSafe cannot fix automatically never shows the button.
  const [option, setOption] = useState<FixOption | null>(null);
  const timer = useRef<number | undefined>(undefined);
  // Held in a ref so a parent that re-renders never restarts a running job.
  const resultCallback = useRef(onResult);
  resultCallback.current = onResult;
  const loggedOut = useRef(onLoggedOut);
  loggedOut.current = onLoggedOut;

  useEffect(() => {
    let cancelled = false;
    getFixOption(findingId)
      .then((value) => {
        if (!cancelled) setOption(value);
      })
      .catch((cause: unknown) => {
        if (cancelled) return;
        if (cause instanceof ApiError && cause.status === 401) loggedOut.current();
        // An unanswered question is not a refusal: the button stays and the
        // server decides when it is pressed.
      });
    return () => {
      cancelled = true;
    };
  }, [findingId]);

  useEffect(
    () => () => {
      if (timer.current !== undefined) window.clearInterval(timer.current);
    },
    [],
  );

  const apply = useCallback((job: AgentJob) => {
    setSteps(job.steps);
    if (job.status === "done" && job.result) {
      setResult(job.result);
      setRunning(false);
      resultCallback.current?.(job.result);
      return true;
    }
    if (job.status === "failed") {
      setFailed(job.detail || "The fix agent could not finish.");
      setRunning(false);
      return true;
    }
    return false;
  }, []);

  const start = useCallback(async () => {
    if (disabled) return;
    setRunning(true);
    setFailed(null);
    setResult(null);
    setSteps([]);
    setReused(false);
    try {
      const job = await startFixAgent(findingId);
      setSteps(job.steps);
      setReused(job.steps.some((step) => step.tool === "verified_fix"));
      if (apply(job)) return;
      timer.current = window.setInterval(() => {
        void getFixAgent(job.job_id)
          .then((value) => {
            if (apply(value) && timer.current !== undefined) {
              window.clearInterval(timer.current);
              timer.current = undefined;
            }
          })
          .catch((cause: unknown) => {
            if (timer.current !== undefined) {
              window.clearInterval(timer.current);
              timer.current = undefined;
            }
            setRunning(false);
            setFailed(
              cause instanceof ApiError
                ? cause.message
                : "The agent's progress could not be read.",
            );
          });
      }, 500);
    } catch (cause: unknown) {
      setRunning(false);
      if (cause instanceof ApiError && cause.status === 401) {
        onLoggedOut();
        return;
      }
      setFailed(
        cause instanceof ApiError ? cause.message : "The fix agent could not be started.",
      );
    }
  }, [apply, disabled, findingId, onLoggedOut]);

  // A finding ShipSafe cannot fix automatically: no button, short manual
  // steps and the copy-prompt route instead.
  if (option && !option.fixable) {
    const placeholder = option.kind === "example-placeholder";
    return (
      <div className={`flex flex-col items-start gap-3 ${compact ? "text-sm" : ""}`}>
        <p className="font-semibold" style={{ color: "var(--ss-amber)" }}>
          {placeholder
            ? `This ${option.word} is a placeholder, so there is nothing to fix`
            : `ShipSafe cannot fix this ${option.word} automatically`}
        </p>
        <p className="ss-body-2">{option.reason}</p>
        <ol className="ss-bullets" aria-label="How to fix it by hand">
          {option.manual_steps.map((step) => (
            <li key={step}>{step}</li>
          ))}
        </ol>
        {fallback}
      </div>
    );
  }

  return (
    <div className={`flex flex-col items-start gap-3 ${compact ? "text-sm" : ""}`}>
      <Button
        size={compact ? "sm" : "md"}
        onClick={() => void start()}
        disabled={disabled || running}
      >
        {running ? "Fixing with AI…" : "Fix with AI"}
      </Button>
      {disabled && disabledReason && (
        <p style={{ color: "var(--ss-amber)" }} className="text-sm">
          {disabledReason}
        </p>
      )}

      {/* The phases the server has really reported, ticked as they finish. */}
      {running && <AgentPhases steps={steps} />}

      {failed && (
        <div role="alert" className="ss-state">
          <p style={{ color: "var(--ss-red)" }}>The agent did not fix this finding.</p>
          <p className="ss-body-2">{failed}</p>
          {fallback}
        </div>
      )}

      {result && !result.diff && (
        <div role="alert" className="ss-state">
          <p style={{ color: "var(--ss-amber)" }}>No patch was offered.</p>
          <p className="ss-body-2">{result.reason}</p>
          {extraNotes(result).map((note) => (
            <p key={note} className="ss-body-2">
              {note}
            </p>
          ))}
          {fallback}
        </div>
      )}

      {result?.diff && (
        <div className="ss-state w-full">
          <p className="font-semibold" style={{ color: "var(--ss-green)" }}>
            {result.label}
          </p>
          <p className="ss-body-2">
            {result.secret_fix
              ? "Written by ShipSafe's own rule on a copy. No model was asked, so nothing was sent anywhere."
              : reused
                ? "Reused the verified fix ShipSafe already proved for this finding. No model call was made."
                : "Written by the model you configured on a copy, then checked by ShipSafe's scanners."}
          </p>
          <CodeText>{result.diff}</CodeText>
          {/*
            Shown once, and only here. A clean rescan proves the value is out of
            the file; it proves nothing about the provider or about Git history.
          */}
          {result.rotate_notice && (
            <p role="note" className="ss-alert ss-alert-amber">
              {result.rotate_notice}
            </p>
          )}
          <p className="ss-body-2">
            The counts at the top of the report do not change yet, because the
            stored scan is not rewritten. This fix is already in the project
            download on the report.
          </p>
          <div className="ss-row">
            {result.patch_url && (
              <a className="ss-btn ss-btn-quiet" href={result.patch_url} download>
                <Icon name="download" />
                Download patch
              </a>
            )}
            {result.zip_url && (
              <a className="ss-btn ss-btn-quiet" href={result.zip_url} download>
                <Icon name="download" />
                Download fixed ZIP
              </a>
            )}
          </div>
          {result.secret_fix ? (
            <p className="ss-help">
              It is not offered as a patch, because a patch shows the line it
              removes and that line holds the {option?.word ?? "secret"}.
            </p>
          ) : (
            <ApplyFix file={result.file} />
          )}
        </div>
      )}
    </div>
  );
}

/**
 * How to apply the patch that was just shown.
 *
 * ShipSafe never writes into the reader's project and never pushes anywhere.
 * For a local project the patch is downloaded and applied by `shipsafe fix`,
 * which backs the file up first, refuses a file that changed since the scan,
 * rescans, and can be undone with `shipsafe undo`. For a ZIP or GitHub scan the
 * downloads above are the whole answer.
 */
function ApplyFix({ file }: { file: string }) {
  const command = `shipsafe fix shipsafe-${file.split("/").pop() ?? "file"}.patch`;
  return (
    <div className="ss-state">
      <p className="font-semibold">Apply fix</p>
      <p className="ss-body-2">
        ShipSafe never changes your project or pushes to your repository. Download
        the patch, then run this in your project folder. The file is backed up
        first, and <code className="ss-mono">shipsafe undo</code> puts it back.
      </p>
      <CodeText>{command}</CodeText>
      <p className="ss-body-2">
        The command refuses to apply the patch if the file has changed since the
        scan, and it scans the folder again afterwards.
      </p>
    </div>
  );
}

/** The phases of a fix, in the order the server runs them. */
const PHASE_ORDER: AgentPhaseKey[] = ["read", "edit", "scan"];

type AgentPhaseKey = "read" | "edit" | "scan";

type PhaseView = {
  key: AgentPhaseKey;
  label: string;
  state: "running" | "done" | "failed";
  /** How many times this phase ran, so a second attempt is visible. */
  runs: number;
};

/**
 * The phases of one fix, folded from the server's own step list.
 *
 * The server reports a step per tool call, and a refused attempt produces
 * another. Folding them into one line per phase keeps the list short and stops
 * a reader seeing the same refusal once per attempt.
 */
function foldPhases(steps: AgentStep[]): PhaseView[] {
  const views = new Map<AgentPhaseKey, PhaseView>();
  for (const step of steps) {
    const key = phaseKeyOf(step.tool);
    if (!key) continue;
    const current = views.get(key);
    const state =
      step.status === "rejected" ? "failed" : step.status === "ok" ? "done" : "running";
    if (!current) {
      views.set(key, { key, label: PHASE_LABEL[key], state, runs: 1 });
      continue;
    }
    // A later step decides the phase: a refused attempt followed by a good one
    // leaves the phase done, not failed.
    views.set(key, { ...current, state, runs: current.runs + 1 });
  }
  return PHASE_ORDER.flatMap((key) => {
    const view = views.get(key);
    return view ? [view] : [];
  });
}

function phaseKeyOf(tool: string): AgentPhaseKey | null {
  if (tool === "read_file") return "read";
  if (tool === "propose_edit") return "edit";
  if (tool === "run_scan") return "scan";
  return null;
}

const PHASE_LABEL: Record<AgentPhaseKey, string> = {
  read: "Reading the file from ShipSafe's copy",
  edit: "Writing a change",
  scan: "Checking the change with ShipSafe's scanners",
};

/**
 * The live list of what the agent is doing.
 *
 * Every line comes from a step the server has already reported. Nothing is
 * timed, so a phase that has not started is simply not there.
 */
function AgentPhases({ steps }: { steps: AgentStep[] }) {
  const phases = foldPhases(steps);
  const runningPhase = phases.find((phase) => phase.state === "running");
  return (
    <div className="ss-state flex w-full flex-col gap-2">
      <p role="status" aria-live="polite" className="ss-body-2">
        {runningPhase
          ? `${runningPhase.label}…`
          : "Working on ShipSafe's copy. Nothing in your project is changed or run."}
      </p>
      {phases.length > 0 && (
        <ol aria-label="Fix agent steps" className="ss-list">
          {phases.map((phase) => (
            <li key={phase.key} className="ss-row" style={{ gap: "var(--ss-2)" }}>
              <Icon
                name={
                  phase.state === "done"
                    ? "check"
                    : phase.state === "failed"
                      ? "cross"
                      : "spinner"
                }
                spinning={phase.state === "running"}
              />
              <span className={phase.state === "running" ? undefined : "ss-muted"}>
                {phase.label}
                {phase.runs > 1 ? ` (attempt ${phase.runs})` : ""}
              </span>
            </li>
          ))}
        </ol>
      )}
    </div>
  );
}
