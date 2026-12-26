import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, getScan, type ScanReport } from "./api";

/**
 * Load one stored report.
 *
 * Shared by the Report screen and the Finding screen so both show the same
 * loading, error and retry behaviour, and so a 401 sends the reader back to
 * the login screen.
 */
export function useScanReport(scanId: string | null, onLoggedOut?: () => void) {
  const [report, setReport] = useState<ScanReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(scanId !== null);
  const [attempt, setAttempt] = useState(0);

  // The callback is only used when a request answers 401. Holding it in a ref
  // keeps it out of the effect's dependencies, so a parent that re-renders
  // never fetches the same report again.
  const loggedOut = useRef(onLoggedOut);
  loggedOut.current = onLoggedOut;

  useEffect(() => {
    if (scanId === null) {
      setReport(null);
      setLoading(false);
      return;
    }
    let cancelled = false;
    setLoading(true);
    setError(null);
    getScan(scanId)
      .then((value) => {
        if (cancelled) return;
        setReport(value);
        setLoading(false);
      })
      .catch((cause: unknown) => {
        if (cancelled) return;
        if (cause instanceof ApiError && cause.status === 401) {
          loggedOut.current?.();
          return;
        }
        setError(
          cause instanceof ApiError ? cause.message : "The report could not be loaded.",
        );
        setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [scanId, attempt]);

  const retry = useCallback(() => setAttempt((value) => value + 1), []);

  return { report, error, loading, retry };
}
