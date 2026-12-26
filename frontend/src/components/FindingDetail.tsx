import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import {
  acknowledgeAiNotice,
  ApiError,
  explainFinding,
  generateFix,
  getFindingPrompt,
  getLanguages,
  type Explanation,
  type Finding,
  type FixResult,
  type Language,
} from "../api";
import { copyText } from "../clipboard";
import { extraNotes } from "../notes";
import { FixAgent } from "./FixAgent";
import { snippetCode } from "../snippet";
import { Alert, Button, CodeText, Heading, Icon, Panel } from "./ui";

const LANGUAGES: Language[] = ["en", "bn"];

export const LANGUAGE_LABEL: Record<Language, string> = {
  en: "English",
  bn: "বাংলা",
};

type StoryLabel = {
  heading: string;
  note: string;
  wrong: string;
  attack: string;
  fix: string;
};

/**
 * Headings for ShipSafe's fixed story. The story text itself is written in the
 * language the reader chose; these labels follow the same choice, so a Bangla
 * reader is not asked to switch back to English to find the three parts.
 */
const STORY_LABEL: Record<Language, StoryLabel> = {
  en: {
    heading: "The story",
    note: "The same story for every project, written by ShipSafe. It is not written by a model, and it is the same whether or not one is set up.",
    wrong: "What is wrong",
    attack: "What an attacker could do",
    fix: "How to fix it",
  },
  bn: {
    heading: "গল্প",
    note: "প্রতিটি প্রজেক্টের জন্য একই গল্প, ShipSafe নিজে লিখেছে। এটি কোনো মডেল লেখেনি, এবং মডেল সেট করা থাকুক বা না থাকুক, গল্পটি একই থাকে।",
    wrong: "কী ভুল",
    attack: "আক্রমণকারী কী করতে পারে",
    fix: "কীভাবে ঠিক করবেন",
  },
};

/**
 * Everything about one finding that needs the network: the story, the
 * explanation, the suggested fix, Fix with AI, Generate fix and the copyable
 * prompt.
 *
 * It is used both by the Finding screen and by the side panel on the Report
 * screen, so the two cannot show different text for the same finding.
 *
 * The explanation is asked for from the server, which uses a model when one is
 * configured and ShipSafe's own built-in text otherwise. Either way the words
 * are ShipSafe's choice, not the scanned project's.
 */
export function FindingDetail({
  findingId,
  finding,
  disabled = false,
  disabledReason = "",
  onExplanation,
  onLoggedOut,
  onFixResult,
  agentFallback,
}: {
  findingId: string;
  /** The stored finding, used only to build the prompt until the server answers. */
  finding: Finding;
  /** Held back while the free-tier notice has not been acknowledged. */
  disabled?: boolean;
  disabledReason?: string;
  /** Called with the explanation, so the caller can title the finding with it. */
  onExplanation?: (explanation: Explanation | null) => void;
  onLoggedOut: () => void;
  /** Called when a fix finished, so the caller can reload what it shows. */
  onFixResult?: (result: FixResult) => void;
  /**
   * What to offer when the agent fails. The Finding screen has the prompt on
   * the same page, so it only needs a link; the side panel has to take the
   * reader to the prompt instead.
   */
  agentFallback?: ReactNode;
}) {
  const [language, setLanguage] = useState<Language>("en");
  const [explanation, setExplanation] = useState<Explanation | null>(null);
  const [explaining, setExplaining] = useState(true);
  const [explainError, setExplainError] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);
  const [modelName, setModelName] = useState("");
  const [aiProvider, setAiProvider] = useState("");
  // The free-tier notice is shown before the first Gemini request, and nothing
  // is sent until the reader acknowledges it.
  const [notice, setNotice] = useState<{ title: string; text: string } | null>(null);
  const [acknowledging, setAcknowledging] = useState(false);
  const [copied, setCopied] = useState(false);
  const [copyFailed, setCopyFailed] = useState(false);
  const [fix, setFix] = useState<FixResult | null>(null);
  const [fixing, setFixing] = useState(false);
  const [fixError, setFixError] = useState<string | null>(null);
  // The prompt the server writes for this finding. It is the same text the
  // Fix with AI agent is given, so what the reader copies and what the agent
  // is asked to do cannot drift apart.
  const [serverPrompt, setServerPrompt] = useState<string | null>(null);
  const copyTimer = useRef<number | undefined>(undefined);
  // Once the reader has copied, the text on screen is what they hold, so a
  // prompt that arrives late must not replace it under them.
  const promptFrozen = useRef(false);

  // The callbacks below are only used to report something upwards. Keeping
  // them in refs means a parent that re-renders never restarts a request.
  const report = useRef(onExplanation);
  report.current = onExplanation;
  const fixResult = useRef(onFixResult);
  fixResult.current = onFixResult;
  const loggedOut = useRef(onLoggedOut);
  loggedOut.current = onLoggedOut;

  useEffect(() => {
    let cancelled = false;
    getLanguages()
      .then((value) => {
        if (cancelled) return;
        setModelName(value.ai_configured ? value.model : "");
        setAiProvider(value.ai_configured ? value.provider : "");
        setNotice(
          value.notice_required ? { title: value.notice_title, text: value.notice } : null,
        );
      })
      .catch(() => {
        // Only the model name is missing; the language switch still works.
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const acknowledgeNotice = useCallback(async () => {
    setAcknowledging(true);
    try {
      await acknowledgeAiNotice();
      setNotice(null);
      // Ask again now that the notice has been read, so the model may be used.
      setAttempt((value) => value + 1);
    } catch (cause: unknown) {
      if (cause instanceof ApiError && cause.status === 401) {
        loggedOut.current();
        return;
      }
      setExplainError("The notice could not be recorded, so nothing was sent to Gemini.");
    } finally {
      setAcknowledging(false);
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    setExplaining(true);
    setExplainError(null);
    explainFinding(findingId, language)
      .then((value) => {
        if (cancelled) return;
        setExplanation(value);
        setExplaining(false);
        report.current?.(value);
      })
      .catch((cause: unknown) => {
        if (cancelled) return;
        if (cause instanceof ApiError && cause.status === 401) {
          loggedOut.current();
          return;
        }
        // No text is invented here. The built-in wording lives on the server,
        // so a failed request is shown as a failure with a retry rather than
        // quietly falling back to English.
        setExplanation(null);
        report.current?.(null);
        setExplainError(
          cause instanceof ApiError
            ? cause.message
            : "The explanation could not be loaded.",
        );
        setExplaining(false);
      });
    return () => {
      cancelled = true;
    };
  }, [findingId, language, attempt]);

  useEffect(() => {
    let cancelled = false;
    promptFrozen.current = false;
    setServerPrompt(null);
    getFindingPrompt(findingId)
      .then((value) => {
        if (cancelled || promptFrozen.current) return;
        setServerPrompt(value.prompt);
      })
      .catch(() => {
        // The prompt is built here from the same fields until the server
        // answers, so a failed request never leaves the reader with nothing.
      });
    return () => {
      cancelled = true;
    };
  }, [findingId]);

  useEffect(
    () => () => {
      if (copyTimer.current !== undefined) window.clearTimeout(copyTimer.current);
    },
    [],
  );

  const requestFix = useCallback(async () => {
    // Nothing is sent to Gemini until the notice has been read.
    if (notice || disabled) return;
    setFixing(true);
    setFixError(null);
    setFix(null);
    try {
      const result = await generateFix(findingId);
      setFix(result);
      fixResult.current?.(result);
    } catch (cause: unknown) {
      if (cause instanceof ApiError && cause.status === 401) {
        loggedOut.current();
        return;
      }
      setFixError(
        cause instanceof ApiError ? cause.message : "The fix could not be generated.",
      );
    } finally {
      setFixing(false);
    }
  }, [disabled, findingId, notice]);

  const copyPrompt = useCallback(async (prompt: string) => {
    promptFrozen.current = true;
    const ok = await copyText(prompt);
    setCopied(ok);
    setCopyFailed(!ok);
    if (copyTimer.current !== undefined) window.clearTimeout(copyTimer.current);
    copyTimer.current = window.setTimeout(() => {
      setCopied(false);
      setCopyFailed(false);
    }, 2500);
  }, []);

  const prompt = serverPrompt ?? buildPrompt(finding, explanation?.fix ?? null);
  const held = Boolean(notice) || disabled;

  return (
    <div className="flex flex-col gap-6">
      <Panel className="flex flex-col gap-4">
        <div className="ss-row" style={{ justifyContent: "space-between" }}>
          <Heading level={2}>{STORY_LABEL[language].heading}</Heading>
          <div role="group" aria-label="Explanation language" className="ss-row">
            {LANGUAGES.map((code) => (
              <Button
                key={code}
                size="sm"
                variant={language === code ? "primary" : "quiet"}
                onClick={() => setLanguage(code)}
              >
                {LANGUAGE_LABEL[code]}
              </Button>
            ))}
          </div>
        </div>
        <p className="ss-body-2">{STORY_LABEL[language].note}</p>
        {explaining ? (
          <p role="status" aria-live="polite" className="ss-body-2">
            Loading the story…
          </p>
        ) : explainError || !explanation ? (
          <p className="ss-body-2">
            The story could not be loaded, so it is left out here.
          </p>
        ) : (
          <dl className="ss-list">
            <div className="ss-panel-2 flex flex-col gap-1">
              <dt className="ss-body-2" style={{ fontWeight: 600 }}>
                {STORY_LABEL[language].wrong}
              </dt>
              <dd>{explanation.story.wrong}</dd>
            </div>
            <div className="ss-panel-2 flex flex-col gap-1">
              <dt className="ss-body-2" style={{ fontWeight: 600 }}>
                {STORY_LABEL[language].attack}
              </dt>
              <dd>{explanation.story.attack}</dd>
            </div>
            <div className="ss-panel-2 flex flex-col gap-1">
              <dt className="ss-body-2" style={{ fontWeight: 600 }}>
                {STORY_LABEL[language].fix}
              </dt>
              <dd>{explanation.story.fix}</dd>
            </div>
          </dl>
        )}
      </Panel>

      <Panel className="flex flex-col gap-4">
        <Heading level={2}>Why it matters</Heading>

        {notice && (
          <div role="alert" className="ss-alert ss-alert-amber flex flex-col items-start gap-3">
            <p style={{ fontWeight: 600 }}>{notice.title}</p>
            <p>{notice.text}</p>
            <p className="ss-body-2">
              Until you accept, ShipSafe sends nothing to Gemini and shows its own
              text below. Scanning never needs Gemini and never asks for this.
            </p>
            <Button onClick={() => void acknowledgeNotice()} disabled={acknowledging}>
              {acknowledging ? "Recording…" : "I understand, use Gemini"}
            </Button>
          </div>
        )}

        {explaining ? (
          <p role="status" aria-live="polite" className="ss-body-2">
            Loading the explanation…
          </p>
        ) : explainError ? (
          <div role="alert" className="ss-state">
            <p style={{ color: "var(--ss-red)" }}>The explanation could not be loaded.</p>
            <p className="ss-body-2">{explainError}</p>
            <Button onClick={() => setAttempt((value) => value + 1)}>Try again</Button>
          </div>
        ) : (
          <>
            <p>{explanation?.why}</p>
            {explanation?.notice && !notice && (
              <Alert tone="amber">{explanation.notice}</Alert>
            )}
            <p className="ss-help">{sourceNote(explanation, modelName, aiProvider)}</p>
          </>
        )}
      </Panel>

      <Panel className="flex flex-col gap-3">
        <Heading level={2}>How to fix it</Heading>
        {explaining ? (
          <p role="status" aria-live="polite" className="ss-body-2">
            Loading the suggested fix…
          </p>
        ) : explainError ? (
          <p className="ss-body-2">
            The suggested fix could not be loaded, so it is left out of the
            prompt below.
          </p>
        ) : (
          <p>{explanation?.fix}</p>
        )}
      </Panel>

      <Panel className="flex flex-col gap-3">
        <Heading level={2}>Fix with AI</Heading>
        <p className="ss-body-2">
          A small agent works on ShipSafe's copy of the file. Its only tools are
          reading a file, proposing an edit and running the ShipSafe scan. It
          has no shell and no network tool, it never runs or installs anything
          from the project, and it tries at most three edits within a time
          limit. A diff is shown only when the finding is gone, the file still
          parses and nothing new appeared.
        </p>
        <p className="ss-body-2">
          A fix here is a change to ShipSafe's copy, not to your project, so the
          counts at the top of the report stay the same until you apply it and
          scan again.
        </p>
        <FixAgent
          findingId={findingId}
          disabled={held}
          disabledReason={
            notice
              ? "Read and accept the Gemini free-tier notice above before using Fix with AI."
              : disabledReason
          }
          onLoggedOut={() => loggedOut.current()}
          onResult={(result) => fixResult.current?.(result)}
          fallback={
            agentFallback ?? (
              <a
                className="ss-help underline"
                style={{ color: "var(--ss-accent)" }}
                href="#fix-with-puku"
              >
                Use the copy-prompt fallback below
              </a>
            )
          }
        />
      </Panel>

      <Panel className="flex flex-col gap-3">
        <Heading level={2}>Generate fix</Heading>
        <p className="ss-body-2">
          ShipSafe rewrites the line on a copy of your code, checks that the copy
          still parses, and scans the copy again. Your own files are never
          changed and nothing from your project is run. A patch is offered only
          when the finding is gone from the rescan and nothing new appeared.
        </p>
        <div>
          <Button onClick={() => void requestFix()} disabled={fixing || held}>
            {fixing ? "Generating…" : "Generate fix"}
          </Button>
        </div>
        {fixing && (
          <p role="status" aria-live="polite" className="ss-body-2">
            Building a copy, checking it, and rescanning it…
          </p>
        )}
        {fixError && (
          <div role="alert" className="ss-state">
            <p style={{ color: "var(--ss-red)" }}>The fix could not be generated.</p>
            <p className="ss-body-2">{fixError}</p>
          </div>
        )}
        {fix && !fix.diff && (
          <div role="alert" className="ss-state">
            <p style={{ color: "var(--ss-amber)" }}>No patch was offered.</p>
            <p className="ss-body-2">{fix.reason}</p>
            {extraNotes(fix).map((note) => (
              <p key={note} className="ss-body-2">
                {note}
              </p>
            ))}
          </div>
        )}
        {fix?.diff && (
          <div className="ss-state w-full">
            <p style={{ color: "var(--ss-green)", fontWeight: 600 }}>{fix.label}</p>
            <p className="ss-body-2">
              {fix.secret_fix
                ? "Written by ShipSafe's own rule on a copy. No model was asked, so nothing was sent anywhere."
                : fix.source === "rule"
                ? "Written by ShipSafe's own rule, not by a model."
                : "Written by the model you configured, then checked by ShipSafe's scanners."}
            </p>
            {extraNotes(fix).map((note) => (
              <p key={note} className="ss-body-2">
                {note}
              </p>
            ))}
            <CodeText>{fix.diff}</CodeText>
            {fix.rotate_notice && (
              <p role="note" className="ss-alert ss-alert-amber">
                {fix.rotate_notice}
              </p>
            )}
            {fix.patch_url ? (
              <>
                <a className="ss-btn ss-btn-quiet" href={fix.patch_url} download>
                  <Icon name="download" />
                  Download patch
                </a>
                <p className="ss-help">
                  Apply it with <span className="ss-mono">git apply</span>, then read
                  the change and test it yourself.
                </p>
              </>
            ) : (
              <p className="ss-help">
                The change is in the fixed ZIP and in the project download on the
                report. It is not offered as a patch, because a patch shows the
                line it removes and that line holds the secret.
              </p>
            )}
          </div>
        )}
      </Panel>

      <Panel id="fix-with-puku" className="flex flex-col gap-3">
        <Heading level={2}>Fix with Puku</Heading>
        <p className="ss-body-2">
          Copy this prompt into your coding agent. It contains no secret, only the
          masked line and ShipSafe's own wording. “Fix with AI” above gives its
          agent this same prompt.
        </p>
        <CodeText>{prompt}</CodeText>
        <div className="ss-row">
          <Button onClick={() => void copyPrompt(prompt)} icon="copy">
            {copied ? "Copied" : "Copy prompt"}
          </Button>
          <span aria-live="polite" className="ss-help">
            {copied
              ? "The prompt is on your clipboard."
              : copyFailed
                ? "The browser refused to copy, so select the text above and copy it."
                : "Works on plain HTTP as well as HTTPS."}
          </span>
        </div>
      </Panel>
    </div>
  );
}

function sourceNote(
  explanation: Explanation | null,
  modelName: string,
  provider: string,
): string {
  if (explanation?.source === "ai") {
    const name = provider === "gemini" ? "Gemini" : "the model";
    return `Written by ${name} (${modelName || "the model you configured"}). It explains this finding only; it does not decide the verdict.`;
  }
  return "ShipSafe's own built-in text. It does not decide the verdict; the rules do.";
}

function buildPrompt(finding: Finding, fix: string | null): string {
  const code = snippetCode(finding.masked_snippet);
  const lines = [
    `Fix this finding in ${finding.file} at line ${finding.line}.`,
    "",
    `Rule: ${finding.rule}`,
    `Severity: ${finding.severity}`,
    "",
    "The line as ShipSafe saw it (any secret is masked):",
    code,
    "",
  ];
  if (fix) {
    lines.push(`Suggested change: ${fix}`, "");
  }
  lines.push(
    "Change only what is needed for this finding. Do not add new dependencies.",
    "Do not print or write any secret. Show me the diff when you are done.",
  );
  return lines.join("\n");
}
