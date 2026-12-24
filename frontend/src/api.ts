/** Thin wrapper around the backend API. Same origin, so no base URL is needed. */

export type Health = {
  status: string;
  service: string;
  version: string;
  login_configured: boolean;
  frontend_built: boolean;
};

export class ApiError extends Error {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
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
  const response = await fetch(path, {
    credentials: "same-origin",
    ...init,
    headers: {
      Accept: "application/json",
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...init?.headers,
    },
  });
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
