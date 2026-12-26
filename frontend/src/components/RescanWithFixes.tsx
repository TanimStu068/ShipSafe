import { useCallback, useEffect, useState } from "react";
import {
  ApiError,
  getRescanFixes,
  type RescanFixes,
} from "../api";
import { Button } from "./ui";

/**
 * "Scan again with my fixes": the way a reader sees what their fixes achieved.
 *
 * The stored scan is never rewritten by a fix, so the report keeps showing the
 * findings the first scan found. This button scans the copy ShipSafe still
 * holds with every proven fix applied to it, and opens the new report. That new
 * report is what is left, and it carries a banner comparing it with this one.
 *
 * The server answers whether it can do this: the fixes were proven against the
 * copy ShipSafe held, so once that copy is gone there is nothing to apply them
 * to and the button says so instead of failing later.
 */
export function RescanWithFixes({
  scanId,
  refresh = 0,
  onRescan,
  onLoggedOut,
}: {
  scanId: string;
  /** Change this to ask the server again, for example after a fix finished. */
  refresh?: number;
  onRescan: (scanId: string) => void;
  onLoggedOut: () => void;
}) {
  const [state, setState] = useState<RescanFixes | null>(null);
  const [failed, setFailed] = useState<string | null>(null);

  const load = useCallback(() => {
    let cancelled = false;
    getRescanFixes(scanId)
      .then((value) => {
        if (cancelled) return;
        setState(value);
        setFailed(null);
      })
      .catch((cause: unknown) => {
        if (cancelled) return;
        if (cause instanceof ApiError && cause.status === 401) {
          onLoggedOut();
          return;
        }
        setFailed(
          cause instanceof ApiError
            ? cause.message
            : "ShipSafe could not say whether this project can be scanned again.",
        );
      });
    return () => {
      cancelled = true;
    };
  }, [scanId, onLoggedOut]);

  useEffect(() => load(), [load, refresh]);

  if (failed) return <p className="ss-help">{failed}</p>;

  if (!state) {
    return (
      <p role="status" aria-live="polite" className="ss-help">
        Checking whether this project can be scanned again…
      </p>
    );
  }

  if (!state.available) {
    return <p className="ss-help">{state.reason}</p>;
  }

  const count = state.fixed_files.length;
  return (
    <div className="flex flex-col items-start gap-2">
      <Button onClick={() => onRescan(scanId)} icon="search">
        Scan again with my fixes
      </Button>
      <p className="ss-help">
        {count === 0
          ? "No fix has passed its rescan yet, so this would scan the same code again."
          : `Scans the code again with ${count} proven fix${count === 1 ? "" : "es"} applied: ${state.fixed_files.join(", ")}. The result is a new report showing what is left.`}
      </p>
    </div>
  );
}
