import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { backendOrigin } from "@/lib/backend-origin";

const SESSION_COOKIE = "kratos_session";

function safeReturnTo(candidate: string | null): string {
  try {
    const parsed = new URL(candidate || "/dashboard", "https://kratossec.invalid");
    if (
      parsed.origin === "https://kratossec.invalid" &&
      !parsed.pathname.startsWith("/login") &&
      !parsed.pathname.startsWith("/api/") &&
      !parsed.pathname.startsWith("/service-unavailable")
    ) {
      return `${parsed.pathname}${parsed.search}${parsed.hash}`;
    }
  } catch { /* invalid return path falls back to the workspace home */ }
  return "/dashboard";
}

/**
 * Server-render boundary for protected pages. Proxy only checks cookie presence; this
 * component validates the actual session with the backend before any protected child
 * content is rendered. API endpoints continue to enforce their own tenant and RBAC rules.
 */
export async function AuthGate({
  required,
  returnTo,
  children,
}: {
  required: boolean;
  returnTo: string | null;
  children: React.ReactNode;
}) {
  if (!required) return children;

  const target = safeReturnTo(returnTo);
  const session = (await cookies()).get(SESSION_COOKIE)?.value;
  if (!session) {
    redirect(`/login?reason=session_required&next=${encodeURIComponent(target)}`);
  }

  let response: Response;
  try {
    response = await fetch(`${backendOrigin()}/api/auth/me`, {
      method: "GET",
      headers: { cookie: `${SESSION_COOKIE}=${session}`, accept: "application/json" },
      cache: "no-store",
      signal: AbortSignal.timeout(4500),
    });
    // The response body is not needed: the status is the authentication decision.
    await response.body?.cancel();
  } catch {
    redirect(`/service-unavailable?returnTo=${encodeURIComponent(target)}`);
  }

  if (response.status === 401) {
    redirect(`/login?reason=session_expired&next=${encodeURIComponent(target)}`);
  }
  if (response.status === 403) {
    redirect("/access-unavailable");
  }
  if (!response.ok) {
    redirect(`/service-unavailable?returnTo=${encodeURIComponent(target)}`);
  }

  return children;
}
