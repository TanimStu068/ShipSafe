import { useCallback, useEffect, useRef, useState } from "react";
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
import { FixAgent } from "../components/FixAgent";
import { snippetCode, snippetDetail } from "../snippet";
import {
  Button,
  CodeText,
  EmptyBlock,
  ErrorBlock,
  Heading,
  LoadingBlock,
  Panel,
  ScannerBadge,
  SeverityBadge,
} from "../components/ui";
import { useScanReport } from "./ProgressScreen";

type FindingProps = {
  scanId: string;
  findingId: string;
  onBack: () => void;
  onLoggedOut: () => void;
};

const LANGUAGES: Language[] = ["en", "bn"];

type StoryLabel = {
  heading: string;
  note: string;
  wrong: string;
  attack: string;
  fix: string;
};

const LANGUAGE_LABEL: Record<Language, string> = {
  en: "English",
  bn: "বাংলা",
};

/**
 * Headings for ShipSafe's fixed story. The story text itself is written in the
 * language the reader chose; these labels follow the same choice so a Bangla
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
 * The Finding screen: file and line, the masked snippet, why it matters, how
 * to fix it, and a prompt to copy for a coding agent.
 *
 * The snippet is shown as plain text and is never treated as an instruction.
 * The explanation is asked for from the server, which uses a model when one is
 * configured and ShipSafe's own built-in text otherwise. Either way the words
 * are ShipSafe's choice, not the scanned project's.
 */
export function FindingScreen({
  scanId,
  findingId,
  onBack,
  onLoggedOut,
}: FindingProps) {
  const { report, error, loading, retry } = useScanReport(scanId);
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

  const finding = report?.findings.find((item) => item.id === findingId) ?? null;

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
        onLoggedOut();
        return;
      }
      setExplainError("The notice could not be recorded, so nothing was sent to Gemini.");
    } finally {
      setAcknowledging(false);
    }
  }, [onLoggedOut]);

  useEffect(() => {
    let cancelled = false;
    setExplaining(true);
    setExplainError(null);
    explainFinding(findingId, language)
      .then((value) => {
        if (cancelled) return;
        setExplanation(value);
        setExplaining(false);
      })
      .catch((cause: unknown) => {
        if (cancelled) return;
        if (cause instanceof ApiError && cause.status === 401) {
          onLoggedOut();
          return;
        }
        // No text is invented here. The built-in wording lives on the server,
        // so a failed request is shown as a failure with a retry rather than
        // quietly falling back to English.
        setExplanation(null);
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
  }, [findingId, language, attempt, onLoggedOut]);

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
    if (notice) return;
    setFixing(true);
    setFixError(null);
    setFix(null);
    try {
      setFix(await generateFix(findingId));
    } catch (cause: unknown) {
      if (cause instanceof ApiError && cause.status === 401) {
        onLoggedOut();
        return;
      }
      setFixError(
        cause instanceof ApiError
          ? cause.message
          : "The fix could not be generated.",
      );
    } finally {
      setFixing(false);
    }
  }, [findingId, notice, onLoggedOut]);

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

  if (loading) return <LoadingBlock label="Loading the finding…" />;
  if (error) {
    return (
      <ErrorBlock title="The finding could not be loaded" detail={error} onRetry={retry} />
    );
  }
  if (!report) {
    return (
      <EmptyBlock
        title="No report"
        detail="This scan has no report to show."
        action={<Button onClick={onBack}>Back to report</Button>}
      />
    );
  }
  if (!finding) {
    return (
      <EmptyBlock
        title="Finding not found"
        detail="That finding is not part of this scan."
        action={<Button onClick={onBack}>Back to report</Button>}
      />
    );
  }

  const code = snippetCode(finding.masked_snippet);
  const detail = snippetDetail(finding.masked_snippet);
  const prompt = serverPrompt ?? buildPrompt(finding, explanation?.fix ?? null);

  return (
    <div className="flex flex-col gap-6">
      <Panel className="flex flex-col gap-4">
        <div className="flex flex-wrap items-center gap-2">
          <SeverityBadge severity={finding.severity} />
          <ScannerBadge scanner={finding.scanner} />
        </div>
        <Heading level={1}>{explanation?.title ?? finding.rule}</Heading>
        <p className="font-mono text-sm break-all text-[#9FB0CC]">
          {finding.file} · line {finding.line}
        </p>
        <p className="text-sm text-[#9FB0CC]">Rule: {finding.rule}</p>
      </Panel>

      <Panel className="flex flex-col gap-3">
        <Heading level={2}>The line</Heading>
        <CodeText>{code}</CodeText>
        {detail && <p className="text-[#9FB0CC]">{detail}</p>}
        <p className="text-sm text-[#9FB0CC]">
          Any secret on this line is replaced with [REDACTED]. The text above is
          shown as plain text and is never run.
        </p>
      </Panel>

      <Panel className="flex flex-col gap-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <Heading level={2}>{STORY_LABEL[language].heading}</Heading>
          <div
            role="group"
            aria-label="Explanation language"
            className="flex flex-wrap gap-2"
          >
            {LANGUAGES.map((code) => (
              <Button
                key={code}
                variant={language === code ? "primary" : "quiet"}
                onClick={() => setLanguage(code)}
              >
                {LANGUAGE_LABEL[code]}
              </Button>
            ))}
          </div>
        </div>
        <p className="text-sm text-[#9FB0CC]">{STORY_LABEL[language].note}</p>
        {explaining ? (
          <p role="status" aria-live="polite" className="text-[#9FB0CC]">
            Loading the story…
          </p>
        ) : explainError || !explanation ? (
          <p className="text-[#9FB0CC]">
            The story could not be loaded, so it is left out here.
          </p>
        ) : (
          <dl className="flex flex-col gap-3">
            <div className="flex flex-col gap-1">
              <dt className="text-sm font-semibold text-[#9FB0CC]">
                {STORY_LABEL[language].wrong}
              </dt>
              <dd>{explanation.story.wrong}</dd>
            </div>
            <div className="flex flex-col gap-1">
              <dt className="text-sm font-semibold text-[#9FB0CC]">
                {STORY_LABEL[language].attack}
              </dt>
              <dd>{explanation.story.attack}</dd>
            </div>
            <div className="flex flex-col gap-1">
              <dt className="text-sm font-semibold text-[#9FB0CC]">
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
          <div
            role="alert"
            className="flex flex-col items-start gap-3 rounded-lg border border-[#F2B84B] p-4"
          >
            <p className="font-semibold text-[#F2B84B]">{notice.title}</p>
            <p className="text-sm">{notice.text}</p>
            <p className="text-sm text-[#9FB0CC]">
              Until you accept, ShipSafe sends nothing to Gemini and shows its own
              text below. Scanning never needs Gemini and never asks for this.
            </p>
            <Button onClick={() => void acknowledgeNotice()} disabled={acknowledging}>
              {acknowledging ? "Recording…" : "I understand, use Gemini"}
            </Button>
          </div>
        )}

        {explaining ? (
          <p role="status" aria-live="polite" className="text-[#9FB0CC]">
            Loading the explanation…
          </p>
        ) : explainError ? (
          <div role="alert" className="flex flex-col items-start gap-3">
            <p className="text-[#F0616D]">The explanation could not be loaded.</p>
            <p className="text-sm text-[#9FB0CC]">{explainError}</p>
            <Button onClick={() => setAttempt((value) => value + 1)}>Try again</Button>
          </div>
        ) : (
          <>
            <p>{explanation?.why}</p>
            {explanation?.notice && !notice && (
              <p role="alert" className="text-sm text-[#F2B84B]">
                {explanation.notice}
              </p>
            )}
            <p className="text-sm text-[#9FB0CC]">
              {sourceNote(explanation, modelName, aiProvider)}
            </p>
          </>
        )}
      </Panel>

      <Panel className="flex flex-col gap-3">
        <Heading level={2}>How to fix it</Heading>
        {explaining ? (
          <p role="status" aria-live="polite" className="text-[#9FB0CC]">
            Loading the suggested fix…
          </p>
        ) : explainError ? (
          <p className="text-[#9FB0CC]">
            The suggested fix could not be loaded, so it is left out of the
            prompt below.
          </p>
        ) : (
          <p>{explanation?.fix}</p>
        )}
      </Panel>

      <Panel className="flex flex-col gap-3">
        <Heading level={2}>Fix with AI</Heading>
        <p className="text-[#9FB0CC]">
          A small agent works on ShipSafe's copy of the file. Its only tools are
          reading a file, proposing an edit and running the ShipSafe scan. It
          has no shell and no network tool, it never runs or installs anything
          from the project, and it tries at most three edits within a time
          limit. A diff is shown only when the finding is gone, the file still
          parses and nothing new appeared.
        </p>
        <p className="text-[#9FB0CC]">
          A fix here is a patch, not a change to your project, so the counts at
          the top of the report stay the same until you apply it and scan again.
        </p>
        <FixAgent
          findingId={findingId}
          disabled={Boolean(notice)}
          disabledReason="Read and accept the Gemini free-tier notice above before using Fix with AI."
          onLoggedOut={onLoggedOut}
          fallback={
            <a className="text-[#4F9CF9] underline" href="#fix-with-puku">
              Use the copy-prompt fallback below
            </a>
          }
        />
      </Panel>

      <Panel className="flex flex-col gap-3">
        <Heading level={2}>Generate fix</Heading>
        <p className="text-[#9FB0CC]">
          ShipSafe rewrites the line on a copy of your code, checks that the copy
          still parses, and scans the copy again. Your own files are never
          changed and nothing from your project is run. A patch is offered only
          when the finding is gone from the rescan and nothing new appeared.
        </p>
        <div>
          <Button onClick={() => void requestFix()} disabled={fixing || Boolean(notice)}>
            {fixing ? "Generating…" : "Generate fix"}
          </Button>
        </div>
        {fixing && (
          <p role="status" aria-live="polite" className="text-[#9FB0CC]">
            Building a copy, checking it, and rescanning it…
          </p>
        )}
        {fixError && (
          <div role="alert" className="flex flex-col items-start gap-2">
            <p className="text-[#F0616D]">The fix could not be generated.</p>
            <p className="text-sm text-[#9FB0CC]">{fixError}</p>
          </div>
        )}
        {fix && !fix.diff && (
          <div role="alert" className="flex flex-col items-start gap-2">
            <p className="text-[#F2B84B]">No patch was offered.</p>
            <p className="text-sm text-[#9FB0CC]">{fix.reason}</p>
            {fix.notes.map((note) => (
              <p key={note} className="text-sm text-[#9FB0CC]">
                {note}
              </p>
            ))}
          </div>
        )}
        {fix?.diff && (
          <div className="flex flex-col items-start gap-3">
            <p className="font-semibold text-[#46C08A]">{fix.label}</p>
            <p className="text-sm text-[#9FB0CC]">
              {fix.source === "rule"
                ? "Written by ShipSafe's own rule, not by a model."
                : "Written by the model you configured, then checked by ShipSafe's scanners."}
            </p>
            {fix.notes.map((note) => (
              <p key={note} className="text-sm text-[#9FB0CC]">
                {note}
              </p>
            ))}
            <CodeText>{fix.diff}</CodeText>
            <a
              className="rounded-lg border border-[#22304D] px-5 py-3 font-semibold hover:border-[#4F9CF9]"
              href={fix.patch_url}
              download
            >
              Download patch
            </a>
            <p className="text-sm text-[#9FB0CC]">
              Apply it with <span className="font-mono">git apply</span>, then read
              the change and test it yourself.
            </p>
          </div>
        )}
      </Panel>

      <Panel id="fix-with-puku" className="flex flex-col gap-3">
        <Heading level={2}>Fix with Puku</Heading>
        <p className="text-[#9FB0CC]">
          Copy this prompt into your coding agent. It contains no secret, only the
          masked line and ShipSafe's own wording. “Fix with AI” above gives its
          agent this same prompt.
        </p>
        <CodeText>{prompt}</CodeText>
        <div className="flex flex-wrap items-center gap-3">
          <Button onClick={() => void copyPrompt(prompt)}>
            {copied ? "Copied" : "Copy prompt"}
          </Button>
          <span aria-live="polite" className="text-sm text-[#9FB0CC]">
            {copied
              ? "The prompt is on your clipboard."
              : copyFailed
                ? "The browser refused to copy, so select the text above and copy it."
                : "Works on plain HTTP as well as HTTPS."}
          </span>
        </div>
      </Panel>

      <div>
        <Button variant="quiet" onClick={onBack}>
          Back to report
        </Button>
      </div>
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
