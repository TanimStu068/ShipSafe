import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import {
  ApiError,
  getFixAgent,
  startFixAgent,
  type AgentJob,
  type AgentStep,
  type FixResult,
} from "../api";
import { Button, CodeText, Icon } from "./ui";

/**
 * ``Fix with AI``: one button, the agent's steps shown as they happen, and the
 * final diff.
 *
 * Nothing here decides anything. The server runs the agent on its own copy of
 * the code, and the diff is shown only after the rescan proved the finding is
 * gone. A failure is said plainly and leaves the copy-prompt fallback in reach.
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
  const timer = useRef<number | undefined>(undefined);
  // Held in a ref so a parent that re-renders never restarts a running job.
  const resultCallback = useRef(onResult);
  resultCallback.current = onResult;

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

      {steps.length > 0 && (
        <ol aria-label="Fix agent steps" aria-live="polite" className="ss-list w-full">
          {steps.map((step, index) => (
            <li key={`${index}-${step.tool}-${step.detail}`} className="flex flex-col">
              <span
                className="font-semibold"
                style={{
                  color:
                    step.status === "rejected" ? "var(--ss-amber)" : "var(--ss-muted)",
                }}
              >
                {stepLabel(step)}
              </span>
              <span className="ss-body-2">{step.detail}</span>
            </li>
          ))}
        </ol>
      )}

      {running && (
        <p role="status" aria-live="polite" className="ss-body-2">
          Working on ShipSafe's copy. Nothing in your project is changed or run.
        </p>
      )}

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
          {result.notes.map((note) => (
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
            {reused
              ? "Reused the verified fix ShipSafe already proved for this finding. No model call was made."
              : "Written by the model you configured on a copy, then checked by ShipSafe's scanners."}
          </p>
          <CodeText>{result.diff}</CodeText>
          <p className="ss-body-2">
            The counts at the top of the report do not change yet, because the
            stored scan is not rewritten. This fix is already in the project
            download on the report, so you can take the whole fixed project
            from there.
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
          <ApplyFix file={result.file} />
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

const TOOL_LABEL: Record<string, string> = {
  read_file: "Read a file",
  propose_edit: "Proposed an edit",
  run_scan: "Ran the ShipSafe scan",
  stop: "Stopped",
  verified_fix: "Verified fix",
};

/** The step's tool name in words, with its outcome. */
function stepLabel(step: AgentStep): string {
  const name = TOOL_LABEL[step.tool] ?? step.tool;
  if (step.status === "running") return `${name}: running`;
  if (step.status === "rejected") return `${name}: refused`;
  return name;
}
