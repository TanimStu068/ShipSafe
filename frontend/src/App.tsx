import { useCallback, useEffect, useState } from "react";
import {
  ApiError,
  getHealth,
  getSession,
  login,
  logout,
  pingProtected,
  type Health,
} from "./api";
import { LoginScreen } from "./components/LoginScreen";
import { StatusRow } from "./components/StatusRow";

type View =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "login"; loginConfigured: boolean; reason: string }
  | { kind: "ready"; health: Health };

export default function App() {
  const [view, setView] = useState<View>({ kind: "loading" });
  const [health, setHealth] = useState<Health | null>(null);
  const [probe, setProbe] = useState<string>("Not checked yet.");
  const [busy, setBusy] = useState(false);

  const refresh = useCallback(async () => {
    setView({ kind: "loading" });
    try {
      const current = await getHealth();
      setHealth(current);
      if (!current.login_configured) {
        setView({
          kind: "login",
          loginConfigured: false,
          reason:
            "The server has no APP_PASSWORD set, so login is disabled. Set it and restart the backend.",
        });
        return;
      }
      const session = await getSession();
      setView(
        session.logged_in
          ? { kind: "ready", health: current }
          : {
              kind: "login",
              loginConfigured: true,
              reason: "Enter the app password to continue.",
            },
      );
    } catch (error) {
      setView({
        kind: "error",
        message:
          error instanceof ApiError
            ? `${error.message} (HTTP ${error.status})`
            : "Could not reach the ShipSafe backend.",
      });
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const handleLogin = useCallback(
    async (password: string) => {
      setBusy(true);
      try {
        await login(password);
        await refresh();
        return null;
      } catch (error) {
        if (error instanceof ApiError) {
          return error.message;
        }
        return "Login failed. Check the server.";
      } finally {
        setBusy(false);
      }
    },
    [refresh],
  );

  const handleProbe = useCallback(async () => {
    setBusy(true);
    try {
      const result = await pingProtected();
      setProbe(`Protected endpoint answered: ${result.status}`);
    } catch (error) {
      setProbe(
        error instanceof ApiError
          ? `${error.message} (HTTP ${error.status})`
          : "Protected endpoint could not be reached.",
      );
    } finally {
      setBusy(false);
    }
  }, []);

  const handleLogout = useCallback(async () => {
    setBusy(true);
    try {
      await logout();
      setProbe("Not checked yet.");
      await refresh();
    } finally {
      setBusy(false);
    }
  }, [refresh]);

  return (
    <main className="mx-auto flex min-h-screen w-full max-w-3xl flex-col gap-6 px-5 py-10">
      <header className="flex flex-col gap-2">
        <h1 className="text-4xl font-bold tracking-tight">ShipSafe</h1>
        <p className="text-[#9FB0CC]">
          AI writes the code. ShipSafe checks it before you ship it.
        </p>
      </header>

      {view.kind === "loading" && (
        <section className="panel p-6" aria-live="polite">
          <p>Checking the server…</p>
        </section>
      )}

      {view.kind === "error" && (
        <section className="panel p-6" role="alert">
          <h2 className="text-2xl font-semibold text-[#F0616D]">
            Server unreachable
          </h2>
          <p className="mt-2">{view.message}</p>
          <button
            type="button"
            onClick={() => void refresh()}
            className="mt-4 rounded-lg bg-[#4F9CF9] px-5 py-2.5 font-semibold text-[#0B1220]"
          >
            Try again
          </button>
        </section>
      )}

      {view.kind === "login" && (
        <LoginScreen
          busy={busy}
          loginConfigured={view.loginConfigured}
          reason={view.reason}
          onSubmit={handleLogin}
        />
      )}

      {view.kind === "ready" && health && (
        <section className="panel flex flex-col gap-4 p-6">
          <h2 className="text-2xl font-semibold">Server status</h2>
          <StatusRow label="Service" value={health.service} />
          <StatusRow label="Version" value={health.version} />
          <StatusRow
            label="Health endpoint"
            value={health.status}
            tone="good"
          />
          <StatusRow
            label="Login"
            value={health.login_configured ? "Password required" : "Disabled"}
            tone={health.login_configured ? "good" : "warn"}
          />
          <StatusRow
            label="Frontend build"
            value={health.frontend_built ? "Served by the backend" : "Missing"}
            tone={health.frontend_built ? "good" : "warn"}
          />

          <p className="mt-2 text-[#9FB0CC]">
            Scanners are not built yet. This screen only confirms that the
            backend, the password login and the built frontend work together.
          </p>

          <div className="flex flex-wrap gap-3">
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleProbe()}
              className="rounded-lg bg-[#4F9CF9] px-5 py-2.5 font-semibold text-[#0B1220] disabled:opacity-60"
            >
              Check protected endpoint
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleLogout()}
              className="rounded-lg border border-[#22304D] px-5 py-2.5 font-semibold disabled:opacity-60"
            >
              Log out
            </button>
          </div>

          <p aria-live="polite" className="text-[#9FB0CC]">
            {probe}
          </p>
        </section>
      )}
    </main>
  );
}
