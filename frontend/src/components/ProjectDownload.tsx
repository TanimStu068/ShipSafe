import { useCallback, useEffect, useState } from "react";
import {
  ApiError,
  getProjectDownload,
  type ProjectDownload as ProjectDownloadState,
} from "../api";
import { Button, Icon } from "./ui";

/**
 * "Download project": the scanned code as a ZIP, with every fix that passed its
 * own rescan applied to it.
 *
 * The button is always shown, because a reader should never have to guess where
 * their fixed code is. It is answered by the server, which says whether
 * ShipSafe still holds a copy of the code to build the ZIP from; when it does
 * not, the reason is shown in place of a link.
 *
 * The button is a link to a GET, so the browser downloads the file itself. It
 * is reloaded whenever ``refresh`` changes, which is how a fix that has just
 * finished makes the count below go up.
 */
export function ProjectDownload({
  scanId,
  refresh = 0,
  onLoggedOut,
}: {
  scanId: string;
  /** Change this to ask the server again, for example after a fix finished. */
  refresh?: number;
  onLoggedOut: () => void;
}) {
  const [state, setState] = useState<ProjectDownloadState | null>(null);
  const [failed, setFailed] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    getProjectDownload(scanId)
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
            : "The project could not be prepared for download.",
        );
      });
    return () => {
      cancelled = true;
    };
  }, [scanId, refresh, onLoggedOut]);

  const reload = useCallback(() => {
    getProjectDownload(scanId)
      .then((value) => {
        setState(value);
        setFailed(null);
      })
      .catch((cause: unknown) => {
        if (cause instanceof ApiError && cause.status === 401) {
          onLoggedOut();
          return;
        }
        setFailed(
          cause instanceof ApiError
            ? cause.message
            : "The project could not be prepared for download.",
        );
      });
  }, [scanId, onLoggedOut]);

  if (failed) {
    return (
      <div className="flex flex-col items-start gap-2">
        <Button variant="quiet" onClick={reload} icon="download">
          Download project
        </Button>
        <p role="alert" className="ss-body-2">
          {failed}
        </p>
      </div>
    );
  }

  if (!state) {
    return (
      <div className="flex flex-col items-start gap-2">
        <Button variant="quiet" disabled icon="download">
          Download project
        </Button>
        <p role="status" aria-live="polite" className="ss-help">
          Checking whether the project can be downloaded…
        </p>
      </div>
    );
  }

  if (!state.available) {
    return (
      <div className="flex flex-col items-start gap-2">
        <Button variant="quiet" disabled icon="download">
          Download project
        </Button>
        <p className="ss-help">{state.reason}</p>
      </div>
    );
  }

  const count = state.fixed_files.length;
  return (
    <div className="flex flex-col items-start gap-2">
      <a className="ss-btn ss-btn-quiet" href={state.download_url} download>
        <Icon name="download" />
        Download project
      </a>
      <p className="ss-help">
        {count === 0
          ? "The scanned code as a ZIP, unchanged, because no fix has passed its rescan yet."
          : `The scanned code as a ZIP with ${count} fixed file${count === 1 ? "" : "s"}: ${state.fixed_files.join(", ")}. Only fixes that passed their own rescan are in it.`}
      </p>
    </div>
  );
}
