import { useState, type FormEvent } from "react";

type LoginScreenProps = {
  busy: boolean;
  loginConfigured: boolean;
  reason: string;
  onSubmit: (password: string) => Promise<string | null>;
};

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
    <section className="panel flex flex-col gap-4 p-6">
      <h2 className="text-2xl font-semibold">Log in</h2>
      <p className="text-[#9FB0CC]">{reason}</p>

      {loginConfigured ? (
        <form className="flex flex-col gap-3" onSubmit={handleSubmit}>
          <label className="flex flex-col gap-1.5" htmlFor="app-password">
            <span>App password</span>
            <input
              id="app-password"
              name="password"
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              className="rounded-lg border border-[#22304D] bg-[#0B1220] px-3.5 py-2.5"
            />
          </label>
          <button
            type="submit"
            disabled={busy || password.length === 0}
            className="self-start rounded-lg bg-[#4F9CF9] px-5 py-2.5 font-semibold text-[#0B1220] disabled:opacity-60"
          >
            {busy ? "Checking…" : "Log in"}
          </button>
        </form>
      ) : (
        <p role="alert" className="text-[#F2B84B]">
          Login is unavailable until APP_PASSWORD is set on the server.
        </p>
      )}

      {error && (
        <p role="alert" className="text-[#F0616D]">
          {error}
        </p>
      )}
    </section>
  );
}
