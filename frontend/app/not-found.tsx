import type { Metadata } from "next";
import { NotFoundScreen } from "@/components/system/SystemRecovery";

export const metadata: Metadata = {
  title: "Page not found · KratoSsec",
  description: "The requested KratoSsec page could not be found.",
  robots: { index: false, follow: false },
};

export default function NotFound() {
  return <NotFoundScreen />;
}
