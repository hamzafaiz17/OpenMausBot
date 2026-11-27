import { useState, type FormEvent } from "react";
import { Lock, Loader2 } from "lucide-react";
import { login } from "../lib/auth";
import { productName } from "../lib/brand";

interface SignInPageProps {
  onSignedIn: () => void;
}

export function SignInPage({ onSignedIn }: SignInPageProps) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (submitting || !email.trim() || !password) return;

    setError(null);
    setSubmitting(true);

    try {
      const result = await login(email.trim(), password);
      if (result.success) {
        onSignedIn();
      } else {
        setError(result.error ?? "Invalid email or password");
      }
    } catch {
      setError("Failed to sign in. Please try again.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <main className="flex min-h-screen items-center justify-center bg-app px-4 text-ink">
      <div className="w-full max-w-[380px] rounded-xl border border-hairline/60 bg-panel p-6 shadow-sm">
        <div className="flex flex-col items-center text-center">
          <div className="flex h-10 w-10 items-center justify-center rounded-full bg-accent/15 text-accent-text">
            <Lock size={18} />
          </div>
          <h1 className="mt-3 text-[18px] font-semibold text-ink">
            Sign in to {productName()}
          </h1>
          <p className="mt-1 text-[13px] text-ink-secondary">
            Enter your credentials to continue
          </p>
        </div>

        <form onSubmit={handleSubmit} className="mt-6 flex flex-col gap-4">
          <div>
            <label
              htmlFor="signin-email"
              className="block text-[12px] font-medium text-ink-secondary"
            >
              Email address
            </label>
            <input
              id="signin-email"
              type="email"
              value={email}
              onChange={(e) => {
                setEmail(e.target.value);
                if (error) setError(null);
              }}
              required
              autoFocus
              autoComplete="username"
              placeholder="admin@example.com"
              spellCheck={false}
              className="mt-1.5 w-full rounded-md border border-hairline/40 bg-inset px-3 py-2 text-[14px] text-ink outline-none transition focus:border-accent-border"
            />
          </div>

          <div>
            <label
              htmlFor="signin-password"
              className="block text-[12px] font-medium text-ink-secondary"
            >
              Password
            </label>
            <input
              id="signin-password"
              type="password"
              value={password}
              onChange={(e) => {
                setPassword(e.target.value);
                if (error) setError(null);
              }}
              required
              autoComplete="current-password"
              placeholder="••••••••••••"
              className="mt-1.5 w-full rounded-md border border-hairline/40 bg-inset px-3 py-2 text-[14px] text-ink outline-none transition focus:border-accent-border"
            />
          </div>

          {error && (
            <div
              role="alert"
              className="rounded-md border border-danger/30 bg-danger/10 px-3 py-2 text-[13px] text-danger"
            >
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={submitting || !email.trim() || !password}
            className="mt-2 flex w-full items-center justify-center gap-2 rounded-md bg-accent px-4 py-2.5 text-[14px] font-medium text-accent-ink transition hover:opacity-90 disabled:opacity-50"
          >
            {submitting && <Loader2 size={16} className="animate-spin" />}
            {submitting ? "Signing in..." : "Sign in"}
          </button>
        </form>
      </div>
    </main>
  );
}
