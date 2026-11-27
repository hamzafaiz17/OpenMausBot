const AUTH_TOKEN_KEY = "omb_auth_token";

type UnauthorizedListener = () => void;
const unauthorizedListeners = new Set<UnauthorizedListener>();

export function getAuthToken(): string | null {
  try {
    return globalThis.localStorage?.getItem(AUTH_TOKEN_KEY) ?? null;
  } catch {
    return null;
  }
}

export function setAuthToken(token: string): void {
  try {
    globalThis.localStorage?.setItem(AUTH_TOKEN_KEY, token);
  } catch {}
}

export function clearAuthToken(): void {
  try {
    globalThis.localStorage?.removeItem(AUTH_TOKEN_KEY);
  } catch {}
}

export function onUnauthorized(listener: UnauthorizedListener): () => void {
  unauthorizedListeners.add(listener);
  return () => {
    unauthorizedListeners.delete(listener);
  };
}

export function notifyUnauthorized(): void {
  clearAuthToken();
  for (const listener of unauthorizedListeners) {
    try {
      listener();
    } catch {}
  }
}
