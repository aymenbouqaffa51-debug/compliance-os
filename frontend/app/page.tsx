import LandingPageClient from "./LandingPageClient";
import { readCompanyIdentity } from "@/lib/company-identity";

/** Server wrapper supplies public legal identity to the hydrated marketing footer. */
export default function HomePage() {
  const identity = readCompanyIdentity();
  return (
    <LandingPageClient
      legalIdentity={{
        registered_name: identity.registered_name,
        legal_form: identity.legal_form,
        rc_number: identity.rc_number,
        rc_city: identity.rc_city,
        ice: identity.ice,
        publisher_contact: identity.publisher_contact,
        dpo_email: identity.dpo_email,
      }}
    />
  );
}
