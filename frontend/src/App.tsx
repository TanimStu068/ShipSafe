import { useCallback, useEffect, useState } from "react";
import {
  ApiError,
  getHealth,
  getSession,
  isLoggedOut,
  login,
  logout,
  scanDemo,
  type Health,
} from "./api";
import { LoginScreen } from "./components/LoginScreen";
import { Button, ErrorBlock, Icon, LoadingBlock } from "./components/ui";
import { CompareScreen } from "./pages/CompareScreen";
import { FindingScreen } from "./pages/FindingScreen";
import { HistoryScreen } from "./pages/HistoryScreen";
import { HomeScreen } from "./pages/HomeScreen";
import { ProgressScreen } from "./pages/ProgressScreen";
import { ReportScreen } from "./pages/ReportScreen";

/**
 * The screens of blueprint section 6, as plain URL routes.
 *
 * Routes are real paths, so a reload keeps the screen and the browser Back
 * button works. The server falls back to index.html for these paths.
 */
type Route =
  | { name: "home" }
  | { name: "progress" }
  | { name: "report"; scanId: string }
  | { name: "finding"; scanId: string; findingId: string }
  | { name: "history" }
  | { name: "compare"; scanId: string; oldId: string };

function parseRoute(pathname: string): Route {
  const parts = pathname.split("/").filter(Boolean);
  if (parts[0] === "history") return { name: "history" };
  if (parts[0] === "progress") return { name: "progress" };
  if (parts[0] === "report" && parts[1]) return { name: "report", scanId: parts[1] };
  if (parts[0] === "compare" && parts[1] && parts[2]) {
    return { name: "compare", scanId: parts[1], oldId: parts[2] };
  }
  if (parts[0] === "finding" && parts[1] && parts[2]) {
    return { name: "finding", scanId: parts[1], findingId: parts[2] };
  }
  return { name: "home" };
}

function routePath(route: Route): string {
  if (route.name === "history") return "/history";
  if (route.name === "progress") return "/progress";
  if (route.name === "report") return `/report/${route.scanId}`;
  if (route.name === "compare") return `/compare/${route.scanId}/${route.oldId}`;
  if (route.name === "finding") return `/finding/${route.scanId}/${route.findingId}`;
  return "/";
}

type View =
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "login"; loginConfigured: boolean; reason: string }
  | { kind: "ready"; health: Health };

export default function App() {
  const [view, setView] = useState<View>({ kind: "loading" });
  const [route, setRoute] = useState<Route>(() => parseRoute(window.location.pathname));
  const [scanInput, setScanInput] = useState<{ url?: string; file?: File } | null>(null);
  const [rescanOf, setRescanOf] = useState<string | null>(null);
  // The scan whose held copy is scanned again with every proven fix applied.
  const [rescanFixesOf, setRescanFixesOf] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [demoBusy, setDemoBusy] = useState(false);
  const [demoProblem, setDemoProblem] = useState<string | null>(null);
  // Bumped to start the same scan again. It is the key of the Progress
  // screen, so a retry mounts a fresh one and its request runs once more.
  const [attempt, setAttempt] = useState(0);

  const navigate = useCallback((next: Route) => {
    const path = routePath(next);
    if (window.location.pathname !== path) {
      window.history.pushState(null, "", path);
    }
    setRoute(next);
    window.scrollTo({ top: 0 });
  }, []);

  useEffect(() => {
    const onPop = () => setRoute(parseRoute(window.location.pathname));
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);

  const refresh = useCallback(async () => {
    setView({ kind: "loading" });
    try {
      const current = await getHealth();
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
        if (error instanceof ApiError) return error.message;
        return "Login failed. Check the server.";
      } finally {
        setBusy(false);
      }
    },
    [refresh],
  );

  const handleLogout = useCallback(async () => {
    setBusy(true);
    try {
      await logout();
      navigate({ name: "home" });
      await refresh();
    } finally {
      setBusy(false);
    }
  }, [navigate, refresh]);

  const startScan = useCallback(
    (input: { url?: string; file?: File }) => {
      setScanInput(input);
      setRescanOf(null);
      setRescanFixesOf(null);
      navigate({ name: "progress" });
    },
    [navigate],
  );

  const startRescan = useCallback(
    (scanId: string) => {
      setRescanOf(scanId);
      setScanInput(null);
      setRescanFixesOf(null);
      navigate({ name: "progress" });
    },
    [navigate],
  );

  const startRescanWithFixes = useCallback(
    (scanId: string) => {
      setRescanFixesOf(scanId);
      setRescanOf(null);
      setScanInput(null);
      navigate({ name: "progress" });
    },
    [navigate],
  );

  // The demo app is generated and scanned on the server, so this only sends
  // one request and opens the report it returns.
  const tryDemo = useCallback(async () => {
    setDemoProblem(null);
    setDemoBusy(true);
    try {
      const report = await scanDemo();
      navigate({ name: "report", scanId: report.id });
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        await refresh();
        return;
      }
      setDemoProblem(
        error instanceof ApiError
          ? error.message
          : "The demo app could not be scanned.",
      );
    } finally {
      setDemoBusy(false);
    }
  }, [navigate, refresh]);

  const openCompare = useCallback(
    (scanId: string, oldId: string) => navigate({ name: "compare", scanId, oldId }),
    [navigate],
  );

  // A scan can only be followed if it was started from this tab.
  const progressInput = route.name === "progress" ? scanInput : null;
  const progressRescan = route.name === "progress" ? rescanOf : null;
  const progressRescanFixes = route.name === "progress" ? rescanFixesOf : null;
  const following =
    progressInput !== null || progressRescan !== null || progressRescanFixes !== null;

  const nav = {
    route,
    busy,
    showNav: view.kind === "ready",
    onHome: () => navigate({ name: "home" }),
    onHistory: () => navigate({ name: "history" }),
    onLogout: () => void handleLogout(),
  };

  return (
    <div className="ss-shell">
      <Sidebar {...nav} />
      <div className="ss-column">
        <TopBar {...nav} />
        <main className="ss-main">
          {view.kind === "loading" && <LoadingBlock label="Checking the server…" />}

          {view.kind === "error" && (
            <ErrorBlock
              title="Server unreachable"
              detail={view.message}
              onRetry={() => void refresh()}
            />
          )}

          {view.kind === "login" && (
            <LoginScreen
              busy={busy}
              loginConfigured={view.loginConfigured}
              reason={view.reason}
              onSubmit={handleLogin}
            />
          )}

          {view.kind === "ready" && route.name === "home" && (
            <HomeScreen
              busy={busy}
              onScan={startScan}
              onOpenHistory={() => navigate({ name: "history" })}
              onTryDemo={() => void tryDemo()}
              demoBusy={demoBusy}
              demoProblem={demoProblem}
            />
          )}

          {view.kind === "ready" && route.name === "progress" && following && (
            <ProgressScreen
              key={attempt}
              input={progressInput ?? undefined}
              rescanOf={progressRescan ?? undefined}
              rescanFixesOf={progressRescanFixes ?? undefined}
              onDone={(scanId) => navigate({ name: "report", scanId })}
              onCancelled={() => navigate({ name: "home" })}
              onRetry={() => setAttempt((value) => value + 1)}
              onUploadInstead={() => navigate({ name: "home" })}
              onLoggedOut={() => void refresh()}
            />
          )}

          {view.kind === "ready" && route.name === "progress" && !following && (
            <ErrorBlock
              title="No scan to follow"
              detail="This scan was started in another tab or the page was reloaded. Check History for the result."
              onRetry={() => navigate({ name: "history" })}
              retryLabel="Open History"
            />
          )}

          {view.kind === "ready" && route.name === "report" && (
            <ReportScreen
              scanId={route.scanId}
              onOpenFinding={(findingId) =>
                navigate({ name: "finding", scanId: route.scanId, findingId })
              }
              onRescan={startRescan}
              onRescanWithFixes={startRescanWithFixes}
              onCompare={openCompare}
              onNewScan={() => navigate({ name: "home" })}
              onOpenHistory={() => navigate({ name: "history" })}
              onLoggedOut={() => void refresh()}
            />
          )}

          {view.kind === "ready" && route.name === "compare" && (
            <CompareScreen
              scanId={route.scanId}
              oldId={route.oldId}
              onBackToReport={(scanId) => navigate({ name: "report", scanId })}
              onNewScan={() => navigate({ name: "home" })}
              onLoggedOut={() => void refresh()}
            />
          )}

          {view.kind === "ready" && route.name === "finding" && (
            <FindingScreen
              scanId={route.scanId}
              findingId={route.findingId}
              onBack={() => navigate({ name: "report", scanId: route.scanId })}
              onLoggedOut={() => void refresh()}
            />
          )}

          {view.kind === "ready" && route.name === "history" && (
            <HistoryScreen
              onOpenScan={(scanId) => navigate({ name: "report", scanId })}
              onRescan={startRescan}
              onCompare={openCompare}
              onNewScan={() => navigate({ name: "home" })}
              onLoggedOut={() => void refresh()}
            />
          )}

          <footer className="ss-help mt-auto pt-2">
            ShipSafe reads your code. It never installs its packages and never runs it.
          </footer>
        </main>
      </div>
    </div>
  );
}

type NavProps = {
  route: Route;
  busy: boolean;
  showNav: boolean;
  onHome: () => void;
  onHistory: () => void;
  onLogout: () => void;
};

function Brand({ onHome }: { onHome: () => void }) {
  return (
    <button type="button" onClick={onHome} className="ss-brand">
      <Icon name="shield" />
      ShipSafe
    </button>
  );
}

/** The fixed sidebar at desktop width. */
function Sidebar({ route, busy, showNav, onHome, onHistory, onLogout }: NavProps) {
  return (
    <aside className="ss-sidebar" aria-label="Sections">
      <div className="mb-4">
        <Brand onHome={onHome} />
      </div>
      {showNav && (
        <nav aria-label="Main navigation" className="flex flex-col gap-1">
          <button
            type="button"
            className="ss-nav-link"
            onClick={onHome}
            disabled={busy}
            aria-current={route.name === "home" ? "page" : undefined}
          >
            <Icon name="plus" />
            New scan
          </button>
          <button
            type="button"
            className="ss-nav-link"
            onClick={onHistory}
            disabled={busy}
            aria-current={route.name === "history" ? "page" : undefined}
          >
            <Icon name="clock" />
            History
          </button>
          <button
            type="button"
            className="ss-nav-link mt-auto"
            onClick={onLogout}
            disabled={busy}
          >
            <Icon name="logout" />
            Log out
          </button>
        </nav>
      )}
    </aside>
  );
}

/** The compact bar at phone width, where the sidebar is hidden. */
function TopBar({ route, busy, showNav, onHome, onHistory, onLogout }: NavProps) {
  return (
    <header className="ss-topbar">
      <Brand onHome={onHome} />
      {showNav && (
        <nav aria-label="Compact navigation" className="ss-row">
          <Button
            variant="ghost"
            size="sm"
            onClick={onHome}
            disabled={busy}
            icon="plus"
            aria-current={route.name === "home" ? "page" : undefined}
          >
            New scan
          </Button>
          <Button
            variant="ghost"
            size="sm"
            onClick={onHistory}
            disabled={busy}
            icon="clock"
          >
            History
          </Button>
          <Button variant="ghost" size="sm" onClick={onLogout} disabled={busy} icon="logout">
            Log out
          </Button>
        </nav>
      )}
    </header>
  );
}

/** Exposed for tests: a logged-out API error must send the user to login. */
export function shouldReturnToLogin(error: unknown): boolean {
  return isLoggedOut(error);
}
