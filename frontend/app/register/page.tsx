import type { Metadata } from "next";
import { OnboardingWizard } from "@/components/OnboardingWizard";

export const metadata: Metadata = {
  title: "Create your workspace | KratoSsec",
  description:
    "Create a KratoSsec compliance workspace: organisation profile, jurisdiction and target frameworks.",
};

/**
 * Registration is the three-step B2B onboarding wizard.
 *
 * The previous route rendered `AuthScreen` in register mode, which collected three
 * fields and then showed a confirmation. A buyer evaluating a GRC platform needs to say
 * who they are, which company they are securing and which standard they are pursuing
 * before the product can show them anything meaningful, so registration is its own flow
 * rather than a tab on the sign-in form.
 */
export default function RegisterPage() {
  return <OnboardingWizard />;
}
