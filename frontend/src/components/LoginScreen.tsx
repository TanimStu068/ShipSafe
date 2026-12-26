import { useState, type FormEvent } from "react";
import { Alert, Button, Icon, Panel } from "./ui";

type LoginScreenProps = {
  busy: boolean;
  loginConfigured: boolean;
  reason: string;
  onSubmit: (password: string) => Promise<string | null>;
};

/**
 * The login screen: one password field, one button, and nothing else.
 *
 * The password is never stored here beyond the field's own value, and it is
 * cleared as soon as the server refuses it.
 */
export function LoginScreen({
  busy,
  loginConfigured,
  reason,
  onSubmit,
}: LoginScreenProps) {
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    const failure = await onSubmit(password);
    if (failure) {
      setError(failure);
      setPassword("");
    }
  }

  return (
    <div className="mx-auto flex w-full max-w-md flex-col gap-6 py-6">
      <div className="flex flex-col items-start gap-2">
        <span className="ss-row ss-badge ss-badge-accent">
          <Icon name="shield" />
          ShipSafe
        </span>
        <h1 className="ss-h1">Log in</h1>
        <p className="ss-body-2">{reason}</p>
      </div>

      <Panel className="flex flex-col gap-4">
        {loginConfigured ? (
          <form className="flex flex-col gap-4" onSubmit={handleSubmit}>
            <div className="flex flex-col gap-2">
              <label className="ss-label" htmlFor="app-password">
                App password
              </label>
              <input
                id="app-password"
                name="password"
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                className="ss-input"
              />
              <span className="ss-help">
                Set by APP_PASSWORD on the server. It is checked there, never here.
              </span>
            </div>
            <Button type="submit" disabled={busy || password.length === 0}>
              {busy ? "Checking…" : "Log in"}
            </Button>
          </form>
        ) : (
          <Alert tone="amber">
            Login is unavailable until APP_PASSWORD is set on the server.
          </Alert>
        )}

        {error && <Alert tone="red">{error}</Alert>}
      </Panel>
    </div>
  );
}
