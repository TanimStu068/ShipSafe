/** Thin wrapper around the backend API. Same origin, so no base URL is needed. */

export type Health = {
  status: string;
  service: string;
  version: string;
  login_configured: boolean;
  frontend_built: boolean;
};

export type Severity = "critical" | "high" | "medium" | "low";

export type ScannerName = "secrets" | "packages" | "vulnerabilities" | "risky_code";

/** A scanner's state in a stored report. */
export type ScannerState = "ok" | "failed" | "not_run";

/** A scanner's state while a scan is running. */
export type JobState = "waiting" | "running" | "finished" | "incomplete" | "failed";

/** A step of the scan, reported by the server as it happens. */
export type StageKey =
  | "connect"
  | "fetch"
  | "read"
  | "secrets"
  | "packages"
  | "vulnerabilities"
  | "risky_code"
  | "report";

export type StageState = "waiting" | "running" | "done" | "failed";

export type Stage = {
  state: StageState;
  /** Real detail from the server, such as the file count. Never invented. */
  detail: string;
};

export type Finding = {
  id: string;
  scanner: ScannerName;
  rule: string;
  severity: Severity;
  file: string;
  line: number;
  masked_snippet: string;
  fingerprint: string;
  /**
   * A hint from the server about what kind of file this is: "test", "example"
   * or "source". It is only shown beside the finding - it never hides a
   * finding or changes its severity.
   */
  file_kind?: FileKind;
};

export type FileKind = "test" | "example" | "source";

export type Counts = Record<Severity, number>;

/** True when a stored scan is one of ShipSafe's own demo scans of planted flaws. */
export function isPlantedDemo(source: string): boolean {
  return source.startsWith("demo:");
}

export type ScanReport = {
  id: string;
  source: string;
  status: string;
  verdict: string;
  created_at: string;
  scanner_states: Partial<Record<ScannerName, ScannerState>>;
  /** ShipSafe's own one-line reason for each scanner that did not finish. */
  scanner_failures?: Partial<Record<ScannerName, string>>;
  /** True when a scanner did not finish, so the results are incomplete. */
  incomplete?: boolean;
  skipped_files: number;
  notes: string[];
  counts: Counts;
  findings: Finding[];
  /**
   * The scan this one came from, when it was produced by scanning the held
   * copy again with proven fixes applied. Empty otherwise.
   */
  parent_scan_id?: string;
};

/**
 * Whether the whole scanned project can be downloaded as a ZIP, and which
 * files a proven fix has changed in it.
 */
export type ProjectDownload = {
  scan_id: string;
  available: boolean;
  /** The files a fix that passed its rescan has changed. */
  fixed_files: string[];
  /** Empty when the project cannot be built. */
  download_url: string;
  /** ShipSafe's own reason when it cannot. */
  reason: string;
};

export type HistoryEntry = {
  id: string;
  source: string;
  status: string;
  verdict: string;
  created_at: string;
  finding_count: number;
  counts: Counts;
  rules: Record<string, number>;
};

export type CommonProblem = {
  rule: string;
  /** ShipSafe's own plain-language title for the rule, from the server. */
  title: string;
  scanner: ScannerName;
  severity: Severity;
  total: number;
  scans: number;
};

export type History = {
  scans: HistoryEntry[];
  most_common_problems: CommonProblem[];
};

export type Language = "en" | "bn";

export type RuleStory = {
  wrong: string;
  attack: string;
  fix: string;
};

export type Explanation = {
  title: string;
  why: string;
  fix: string;
  /** "ai" when a model wrote it, "builtin" when ShipSafe's own text was used. */
  source: "ai" | "builtin";
  language: Language;
  /**
   * ShipSafe's own fixed story for the rule, in the requested language. It is
   * never written by a model, so it is the same with or without AI configured.
   */
  story: RuleStory;
  /**
   * Why no model text is shown, when a model was configured but could not
   * answer, or answered with something ShipSafe will not show. Empty otherwise.
   */
  notice: string;
};

export type Languages = {
  languages: Language[];
  ai_configured: boolean;
  /** "gemini", "openai", or "" when no model is configured. */
  provider: string;
  model: string;
  /** True until this session has acknowledged the free-tier data-use notice. */
  notice_required: boolean;
  notice: string;
  notice_title: string;
};

/**
 * The answer to "Generate fix". A patch is only present when the rescan proved
 * it: the finding was gone, nothing new appeared, and both scans finished.
 */
export type FixResult = {
  status: "passed_rescan" | "rejected";
  /** "rule" for a dependency upgrade, "ai" for a code finding. */
  source: "rule" | "ai" | "";
  /**
   * The wording for a patch that exists. A patch written by ShipSafe's own
   * rule reads "Passed rescan - review and test before using"; a patch written
   * by the AI agent reads "No longer detected - not tested by running",
   * because nothing ever ran the changed code.
   */
  label: string;
  reason?: string;
  file: string;
  notes: string[];
  fix_id?: string;
  diff?: string;
  patch_url?: string;
  /** Present when ShipSafe can also hand back the fixed project as a ZIP. */
  zip_url?: string;
  /** True when ShipSafe's own rule rewrote a secret, so no model was asked. */
  secret_fix?: boolean;
  /** The one sentence shown after any secret fix. */
  rotate_notice?: string;
};

/**
 * Whether one finding can be fixed automatically, and what to do when it
 * cannot. The screen asks this before offering "Fix with AI".
 */
export type FixOption = {
  fixable: boolean;
  /** "example-placeholder" or "source-env" when it can be fixed. */
  kind: string;
  reason: string;
  /** "password", "token" or "key", matching the finding. */
  word: string;
  /** Short steps shown instead of the button when it cannot be fixed. */
  manual_steps: string[];
};

/** One thing the fix agent did. Shown as it happens, never replayed later. */
export type AgentStep = {
  tool: string;
  status: string;
  detail: string;
};

export type AgentJob = {
  job_id: string;
  status: "running" | "done" | "failed";
  steps: AgentStep[];
  result: FixResult | null;
  detail: string;
};

export type CompareReason =
  | "scanner_failed"
  | "file_skipped"
  | "file_not_checked"
  | "lookup_not_done"
  | "manifest_not_read"
  | "no_coverage";

/**
 * One finding inside a comparison. Deliberately has no snippet: the Compare
 * screen only names a finding, so nothing from the scanned code is rendered.
 */
export type ComparedFinding = {
  fingerprint: string;
  scanner: ScannerName;
  rule: string;
  severity: Severity;
  file: string;
  line: number;
  subject?: string;
  reason?: CompareReason;
  reason_text?: string;
};

export type Comparison = {
  old_scan_id: string;
  new_scan_id: string;
  old_verdict: string;
  new_verdict: string;
  fixed: ComparedFinding[];
  remaining: ComparedFinding[];
  new: ComparedFinding[];
  not_confirmed_fixed: ComparedFinding[];
  counts: {
    fixed: number;
    remaining: number;
    new: number;
    not_confirmed_fixed: number;
  };
  notes: string[];
};

export type ScanJob = {
  job_id: string;
  status: "running" | "done" | "failed";
  scanners: Record<ScannerName, JobState>;
  /** Every step of the scan, in order, as the server reports it. */
  stages: Record<StageKey, Stage>;
  scan_id: string | null;
  detail: string | null;
  /** ShipSafe's own reason code for a failure. Never text from the scanned code. */
  reason: string | null;
};

export class ApiError extends Error {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

/** True when the session cookie is gone, so the screen should ask to log in. */
export function isLoggedOut(error: unknown): boolean {
  return error instanceof ApiError && error.status === 401;
}

async function readErrorDetail(response: Response): Promise<string> {
  try {
    const body = (await response.json()) as { detail?: unknown };
    if (typeof body.detail === "string") {
      return body.detail;
    }
  } catch {
    // Fall through to a generic message when the body is not JSON.
  }
  return `Request failed with status ${response.status}.`;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  // A FormData body must keep the browser's own multipart Content-Type, which
  // carries the boundary. Setting application/json on it breaks the upload.
  const isJsonBody = typeof init?.body === "string";
  let response: Response;
  try {
    response = await fetch(path, {
      credentials: "same-origin",
      ...init,
      headers: {
        Accept: "application/json",
        ...(isJsonBody ? { "Content-Type": "application/json" } : {}),
        ...init?.headers,
      },
    });
  } catch {
    throw new ApiError("Could not reach the ShipSafe backend.", 0);
  }
  if (!response.ok) {
    throw new ApiError(await readErrorDetail(response), response.status);
  }
  return (await response.json()) as T;
}

export function getHealth(): Promise<Health> {
  return request<Health>("/api/health");
}

export function getSession(): Promise<{ logged_in: boolean }> {
  return request<{ logged_in: boolean }>("/api/session");
}

export function login(password: string): Promise<{ status: string }> {
  return request<{ status: string }>("/api/login", {
    method: "POST",
    body: JSON.stringify({ password }),
  });
}

export function logout(): Promise<{ status: string }> {
  return request<{ status: string }>("/api/logout", { method: "POST" });
}

export function pingProtected(): Promise<{ status: string }> {
  return request<{ status: string }>("/api/protected/ping");
}

/** Start a scan and get a job id to poll, so the Progress screen can follow it. */
export function startScan(input: {
  url?: string;
  file?: File;
}): Promise<ScanJob> {
  const body = new FormData();
  if (input.file) {
    body.append("upload", input.file, input.file.name);
  }
  const query = input.url ? `?url=${encodeURIComponent(input.url)}` : "";
  return request<ScanJob>(`/api/scans/progress${query}`, {
    method: "POST",
    body,
  });
}

export function getScanProgress(jobId: string): Promise<ScanJob> {
  return request<ScanJob>(`/api/scans/progress/${encodeURIComponent(jobId)}`);
}

/**
 * Generate ShipSafe's own demo app on the server, scan it, and return the
 * report. The server writes the app to a temporary folder, reads it as data,
 * and deletes the folder; nothing in it is ever run or installed.
 */
export function scanDemo(): Promise<ScanReport> {
  return request<ScanReport>("/api/scans/demo", { method: "POST" });
}

export function getScan(scanId: string): Promise<ScanReport> {
  return request<ScanReport>(`/api/scans/${encodeURIComponent(scanId)}`);
}

/** Ask whether the whole project can be downloaded, and with which fixes in it. */
export function getProjectDownload(scanId: string): Promise<ProjectDownload> {
  return request<ProjectDownload>(`/api/scans/${encodeURIComponent(scanId)}/project`);
}

/** Repeat a stored public-GitHub scan as a job the Progress screen can follow. */
export function startRescan(scanId: string): Promise<ScanJob> {
  return request<ScanJob>(`/api/scans/${encodeURIComponent(scanId)}/rescan/progress`, {
    method: "POST",
  });
}

/** Whether this scan can be scanned again with its proven fixes applied. */
export type RescanFixes = {
  scan_id: string;
  available: boolean;
  /** The files a proven fix has changed, so the button can say what it will do. */
  fixed_files: string[];
  /** ShipSafe's own reason when it cannot. */
  reason: string;
};

/** Ask whether the held copy can be scanned again with every proven fix in it. */
export function getRescanFixes(scanId: string): Promise<RescanFixes> {
  return request<RescanFixes>(`/api/scans/${encodeURIComponent(scanId)}/rescan-fixes`);
}

/** Scan the held copy again with every proven fix applied, as a followable job. */
export function startRescanWithFixes(scanId: string): Promise<ScanJob> {
  return request<ScanJob>(
    `/api/scans/${encodeURIComponent(scanId)}/rescan-fixes/progress`,
    { method: "POST" },
  );
}

/** Compare the newer scan (first argument of the URL) with an older one. */
export function compareScans(scanId: string, oldId: string): Promise<Comparison> {
  return request<Comparison>(
    `/api/scans/${encodeURIComponent(scanId)}/compare/${encodeURIComponent(oldId)}`,
  );
}

export function getHistory(): Promise<History> {
  return request<History>("/api/history");
}

/**
 * Explain one stored finding. Only the language is sent; the finding itself is
 * read on the server, so a client cannot supply its own text to explain.
 */
export function explainFinding(
  findingId: string,
  language: Language,
): Promise<Explanation> {
  return request<Explanation>(`/api/findings/${encodeURIComponent(findingId)}/explain`, {
    method: "POST",
    body: JSON.stringify({ language }),
  });
}

export function getLanguages(): Promise<Languages> {
  return request<Languages>("/api/languages");
}

/**
 * Record that this session read the notice about what the free Gemini tier does
 * with submitted content. The server sends nothing to Gemini until this has
 * been called.
 */
export function acknowledgeAiNotice(): Promise<{ status: string }> {
  return request<{ status: string }>("/api/ai/notice/acknowledge", { method: "POST" });
}

/**
 * Ask the server for a candidate patch for one stored finding. Nothing is sent
 * but the id: the finding and the code are read on the server.
 */
export function generateFix(findingId: string): Promise<FixResult> {
  return request<FixResult>(`/api/findings/${encodeURIComponent(findingId)}/fix`, {
    method: "POST",
  });
}

/** Whether this finding can be fixed automatically. Sends nothing to a model. */
export function getFixOption(findingId: string): Promise<FixOption> {
  return request<FixOption>(`/api/findings/${encodeURIComponent(findingId)}/fix-option`);
}

/**
 * The one prompt ShipSafe writes for a finding, built on the server from the
 * stored finding. It is the text the Finding screen shows to copy and the text
 * ``Fix with AI`` gives the agent, so the two cannot drift apart.
 */
export function getFindingPrompt(findingId: string): Promise<{ prompt: string }> {
  return request<{ prompt: string }>(
    `/api/findings/${encodeURIComponent(findingId)}/prompt`,
  );
}

/** Start ``Fix with AI`` and get a job id whose steps can be polled. */
export function startFixAgent(findingId: string): Promise<AgentJob> {
  return request<AgentJob>(`/api/findings/${encodeURIComponent(findingId)}/agent`, {
    method: "POST",
  });
}

export function getFixAgent(jobId: string): Promise<AgentJob> {
  return request<AgentJob>(`/api/agent/${encodeURIComponent(jobId)}`);
}
