import { useRef, useState, type FormEvent } from "react";
import { Alert, Button, Heading, Icon, Panel } from "../components/ui";

const MAX_UPLOAD_BYTES = 20 * 1024 * 1024;

type HomeProps = {
  busy: boolean;
  onScan: (input: { url?: string; file?: File }) => void;
  onOpenHistory: () => void;
  /** Start a scan of ShipSafe's own generated demo app. */
  onTryDemo: () => void;
  /** True while the demo scan request is in flight. */
  demoBusy: boolean;
  /** Why the demo scan could not be started, in ShipSafe's own words. */
  demoProblem: string | null;
};

/**
 * The Home screen: one input box, a ZIP upload and a Scan button.
 *
 * The client only checks that something was entered and that the file is not
 * obviously too big. The server does the real intake checks.
 */
export function HomeScreen({
  busy,
  onScan,
  onOpenHistory,
  onTryDemo,
  demoBusy,
  demoProblem,
}: HomeProps) {
  const [url, setUrl] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setProblem(null);

    const trimmed = url.trim();
    if (!trimmed && !file) {
      setProblem("Paste a GitHub URL or choose a ZIP file first.");
      return;
    }
    if (trimmed && file) {
      setProblem("Use either a GitHub URL or a ZIP file, not both.");
      return;
    }
    if (file && file.size > MAX_UPLOAD_BYTES) {
      setProblem("That file is larger than the 20 MB limit.");
      return;
    }
    if (trimmed) {
      onScan({ url: trimmed });
      return;
    }
    onScan({ file: file ?? undefined });
  }

  return (
    <div className="flex flex-col gap-6">
      <header className="flex flex-col gap-2">
        <h1 className="ss-h1">Check your code before you ship it</h1>
        <p className="ss-body-2 max-w-2xl">
          ShipSafe reads your code and looks for secrets, risky packages, known
          vulnerabilities and risky code. Nothing is installed and nothing is run.
        </p>
      </header>

      <div className="ss-grid-2">
        <Panel className="flex flex-col gap-5">
          <div className="flex flex-col gap-1">
            <Heading level={2}>Scan a repository</Heading>
            <p className="ss-help">Only public https://github.com/owner/repo links are accepted.</p>
          </div>
          <form className="flex flex-col gap-5" onSubmit={handleSubmit} noValidate>
            <div className="flex flex-col gap-2">
              <label className="ss-label" htmlFor="github-url">
                GitHub repository URL
              </label>
              <input
                id="github-url"
                name="url"
                type="url"
                inputMode="url"
                autoComplete="off"
                placeholder="https://github.com/owner/repo"
                value={url}
                onChange={(event) => setUrl(event.target.value)}
                className="ss-input"
              />
            </div>

            <div className="ss-row" aria-hidden="true">
              <span className="h-px flex-1" style={{ backgroundColor: "var(--ss-line)" }} />
              <span className="ss-help">or</span>
              <span className="h-px flex-1" style={{ backgroundColor: "var(--ss-line)" }} />
            </div>

            <div className="flex flex-col gap-2">
              <label className="ss-label" htmlFor="zip-upload">
                Upload a ZIP of your code
              </label>
              <input
                ref={fileInput}
                id="zip-upload"
                name="upload"
                type="file"
                accept=".zip,application/zip"
                onChange={(event) => setFile(event.target.files?.[0] ?? null)}
                className="ss-input"
              />
              <span className="ss-help">
                Up to 20 MB. The ZIP is read in memory and never extracted.
              </span>
              {file && (
                <p className="ss-help">
                  Selected: <span className="ss-mono">{file.name}</span>
                </p>
              )}
            </div>

            {problem && <Alert tone="amber">{problem}</Alert>}

            <div className="ss-row">
              <Button type="submit" disabled={busy} icon="search">
                {busy ? "Starting…" : "Scan"}
              </Button>
              <Button variant="quiet" onClick={onOpenHistory} disabled={busy} icon="clock">
                Past scans
              </Button>
            </div>
          </form>
        </Panel>

        <div className="flex flex-col gap-4">
          <Panel className="flex flex-col gap-3">
            <div className="ss-row">
              <Icon name="shield" />
              <Heading level={2}>See it on a flawed app</Heading>
            </div>
            <p className="ss-body-2">
              ShipSafe writes its own small app with flaws planted on purpose, scans
              it, and deletes it. Nothing in it is run and none of its packages is
              installed. The findings are planted flaws, not problems in your code.
            </p>
            <div className="ss-row">
              <Button onClick={onTryDemo} disabled={busy || demoBusy}>
                {demoBusy ? "Building the demo…" : "Try a vulnerable app"}
              </Button>
            </div>
            {demoProblem && <Alert tone="red">{demoProblem}</Alert>}
          </Panel>

          <Panel className="flex flex-col gap-3">
            <Heading level={3}>What ShipSafe checks</Heading>
            <ul className="ss-bullets">
              <li>Secrets: API keys, tokens, passwords, private keys, a committed .env</li>
              <li>Packages: names not on the public registry, very new packages, install scripts</li>
              <li>Known vulnerabilities: published advisories for pinned versions</li>
              <li>Risky code: SQL built from strings, eval, shell commands, TLS off, open CORS</li>
            </ul>
            <p className="ss-help">
              A scan only covers what these four checks look at. It cannot tell you
              that the code is free of every problem.
            </p>
          </Panel>
        </div>
      </div>
    </div>
  );
}
