"use client";

import { RouteErrorScreen } from "@/components/system/SystemRecovery";

/** Route boundary: show a safe recovery path, never an exception or stack trace. */
export default function Error({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return <RouteErrorScreen reset={reset} digest={error.digest} />;
}
