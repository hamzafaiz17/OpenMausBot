import { useEffect, useState, type ReactNode } from "react";
import { checkAuthMe, onUnauthorized } from "../lib/auth";
import { SignInPage } from "./SignInPage";

interface AuthGateProps {
  children: ReactNode;
}

export function AuthGate({ children }: AuthGateProps) {
  const [status, setStatus] = useState<"checking" | "authenticated" | "unauthenticated">("checking");

  useEffect(() => {
    let cancelled = false;

    checkAuthMe().then((res) => {
      if (cancelled) return;
      setStatus(res.authenticated ? "authenticated" : "unauthenticated");
    });

    const unsubscribe = onUnauthorized(() => {
      setStatus("unauthenticated");
    });

    return () => {
      cancelled = true;
      unsubscribe();
    };
  }, []);

  if (status === "checking") {
    return <div className="flex min-h-screen items-center justify-center bg-app" />;
  }

  if (status === "unauthenticated") {
    return <SignInPage onSignedIn={() => setStatus("authenticated")} />;
  }

  return <>{children}</>;
}
