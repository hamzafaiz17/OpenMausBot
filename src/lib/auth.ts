import { clearAuthToken, getAuthToken, notifyUnauthorized, onUnauthorized, setAuthToken } from "./auth-storage.ts";
import { serverFetch } from "./relay-server.ts";

export { clearAuthToken, getAuthToken, notifyUnauthorized, onUnauthorized, setAuthToken };

export interface AuthMeResult {
  authenticated: boolean;
  email?: string;
}

export interface LoginResult {
  success: boolean;
  email?: string;
  error?: string;
}

export async function login(email: string, password: string): Promise<LoginResult> {
  try {
    const res = await serverFetch("/api/auth/login", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ email, password }),
    });
    const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (res.ok && data?.authenticated === true) {
      if (typeof data.token === "string") {
        setAuthToken(data.token);
      }
      return { success: true, email: typeof data.email === "string" ? data.email : undefined };
    }
    return {
      success: false,
      error: typeof data?.error === "string" ? data.error : "Invalid credentials",
    };
  } catch (err) {
    return {
      success: false,
      error: err instanceof Error ? err.message : "Failed to sign in",
    };
  }
}

export async function logout(): Promise<void> {
  try {
    await serverFetch("/api/auth/logout", { method: "POST" });
  } catch {}
  notifyUnauthorized();
}

export async function checkAuthMe(): Promise<AuthMeResult> {
  try {
    const res = await serverFetch("/api/auth/me");
    if (!res.ok) {
      clearAuthToken();
      return { authenticated: false };
    }
    const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (data?.authenticated === true) {
      return {
        authenticated: true,
        email: typeof data.email === "string" ? data.email : undefined,
      };
    }
    clearAuthToken();
    return { authenticated: false };
  } catch {
    clearAuthToken();
    return { authenticated: false };
  }
}
