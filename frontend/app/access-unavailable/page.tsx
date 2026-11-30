import type { Metadata } from "next";
import { AccessUnavailableScreen } from "@/components/auth/AccessUnavailableScreen";

export const metadata: Metadata = { title: "Workspace access unavailable · KratoSsec", robots: { index: false, follow: false } };
export default function AccessUnavailablePage() { return <AccessUnavailableScreen />; }
