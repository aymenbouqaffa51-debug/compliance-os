/**
 * Shared components: the control drawer, verified-asset proof panel, the AI
 * copilot drawer, and the create-client modal.
 *
 * These four sit in one module because they are the last surfaces that still
 * shipped English-only, and because they are the surfaces reached from more than
 * one page: the drawer opens from the dashboard, the proof panel from Security,
 * the copilot from every page via the shell, and the create-client modal from both
 * the client list and the top bar. A per-page module would have forced the same
 * string into four files.
 *
 * VOCABULARY FOLLOWS core.ts
 * "Recalculate posture", never "re-derive"; "Readiness program", never
 * "programme"; nothing called an "audit dossier". The French side is written for
 * a Moroccan/EU procurement reader (Vanta/Wiz register), not glossed word for
 * word: "écart" for a control gap, "preuve" for evidence, "périmètre" for scope.
 *
 * WHAT IS DATA AND STAYS UNTRANSLATED
 * Gate-fact identifiers (`has_cloud`, `is_iiv`…), enum values (`gap`, `dns_txt`),
 * country names sent as values, and the Moroccan example data in placeholders
 * (a Casablanca street address, `atlas.ma`, `Sara Benali`). Those are payload and
 * sample values, not copy — translating them would change what is sent to the API
 * or make the sample stop looking like the market it illustrates.
 */

import { defineMessages } from "./define";

export const components = defineMessages({
  en: {
    /* ══════════════════════════════════════════════════════════════════
       CONTROL DRAWER
       ══════════════════════════════════════════════════════════════════ */
    "cd.summary": "{gap} gaps · {partial} partial · {notAssessed} not assessed",
    "cd.recalculate": "Recalculate",
    "cd.recalculateTitle":
      "Recalculate control states from scans, findings, policies and CVE exposure",
    "cd.close": "Close",
    "cd.tab.all": "All controls",
    "cd.tab.gap": "Open gaps",
    "cd.tab.partial": "Partial",
    "cd.tab.notAssessed": "Not assessed",
    "cd.loading": "Loading controls…",
    "cd.empty": "Nothing in this filter.",
    "cd.error.load": "Could not load controls",
    "cd.error.save": "Could not save verdict",
    "cd.error.reconcile": "Recalculation failed",
    "cd.section.requirement": "Requirement",
    "cd.section.why": "Why this state",
    "cd.section.signals": "Evidence signals",
    "cd.section.evidence": "Evidence an auditor asks for",
    "cd.section.note": "Recorded note",
    "cd.section.verdict": "Set verdict",
    "cd.lastBy": "— last by {name}",
    "cd.verdictNote":
      "A manual verdict is recorded against your name and is never overwritten by automated signals. Conflicting findings remain visible for review; a reviewer must explicitly reassess the control.",
    "cd.verdict.implemented": "Implemented",
    "cd.verdict.partial": "Partial",
    "cd.verdict.gap": "Gap",
    "cd.verdict.notApplicable": "N/A",
    "cd.source.monitor": "Config monitor",
    "cd.source.activeCheck": "Active check engine",
    "cd.source.cve": "CVE / KEV",
    "cd.source.offensive": "Specialist finding",
    "cd.source.policy": "Policy",
    "cd.source.manual": "Manual",

    /* ══════════════════════════════════════════════════════════════════
       VERIFIED ASSETS PANEL
       ══════════════════════════════════════════════════════════════════ */
    "vap.title": "Verified assets",
    "vap.lede":
      "A host can only be scanned once you have proven you control it. Publish the record below and we will check it.",
    "vap.refresh": "Refresh",
    "vap.scopeLink": "Set scan authorization scope",
    "vap.hostname": "Hostname",
    "vap.hostnamePlaceholder": "app.example.ma",
    "vap.method": "Proof method",
    "vap.method.dns": "DNS TXT record",
    "vap.method.http": "HTTP file",
    "vap.method.dnsShort": "DNS TXT",
    "vap.method.httpShort": "HTTP file",
    "vap.getProof": "Get proof",
    "vap.adding": "Adding…",
    "vap.publishThenVerify": "Publish this, then verify",
    "vap.record": "Record",
    "vap.fileUrl": "File URL",
    "vap.value": "Value",
    "vap.propagation":
      "DNS changes can take a few minutes to propagate. The check is safe to retry.",
    "vap.checkNow": "Check now",
    "vap.checking": "Checking…",
    "vap.verify": "Verify",
    "vap.verifyAria": "Verify ownership of {hostname}",
    "vap.verified": "Verified",
    "vap.expired": "Proof expired",
    "vap.notVerified": "Not verified",
    "vap.listAria": "Verified assets",
    "vap.loading": "Loading assets…",
    "vap.emptyTitle": "No assets yet.",
    "vap.emptyBody":
      "Add a hostname above to start. Scanning stays disabled for a host until its proof is verified.",
    "vap.verifiedMsg": "{hostname} verified. It can now be scanned.",
    "vap.notFound": "The proof was not found yet.",
    "vap.error.load": "Could not load verified assets.",
    "vap.error.add": "Could not register that host.",
    "vap.error.verify": "Verification failed.",

    /* ══════════════════════════════════════════════════════════════════
       AGENT PANEL — the AI copilot drawer
       ══════════════════════════════════════════════════════════════════ */
    "agent.title": "Compliance agent",
    "agent.groundedIn": "grounded in {client}",
    "agent.noClient": "no client selected",
    "agent.clear": "Clear conversation",
    "agent.esc": "Esc",
    "agent.emptyTitle": "Answers come only from your recorded data",
    "agent.emptyBody":
      "Every claim is cited to a control, a monitor check or a score. If the data does not support an answer, the agent says so instead of guessing.",
    "agent.suggestions": "Try asking",
    "agent.noClientBody":
      "Create a client first. The agent has nothing to reason about without a compliance record.",
    "agent.limitedData": "limited data",
    "agent.polished": "polished",
    "agent.reading": "reading your compliance record",
    "agent.placeholder": "Ask about gaps, readiness, monitors…",
    "agent.placeholderNoClient": "Select a client first",
    "agent.send": "Send",
    "agent.footer": "grounded in your data · cited · never invents a pass",
    "agent.errorRequest": "Request failed",

    /* ══════════════════════════════════════════════════════════════════
       CREATE CLIENT
       ══════════════════════════════════════════════════════════════════ */
    "cc.title": "Add a client",
    "cc.subtitle":
      "Your answers below decide which frameworks and controls apply. Nothing here is a legal opinion — it is the scope we will assess against.",
    "cc.dialogAria": "Add a client",
    "cc.close": "Close",

    "cc.section.company": "Company",
    "cc.section.companyNote": "what appears on the report",
    "cc.field.legalName": "Legal name",
    "cc.field.legalNameHint": "Exactly as it appears on the registre de commerce.",
    "cc.placeholder.legalName": "Atlas Software SARL",
    "cc.field.slug": "Workspace slug (optional)",
    "cc.field.slugHintUsed":
      "Used in URLs and exports: {slug}. Immutable after creation.",
    "cc.field.slugHintDerived": "Derived from the legal name. Immutable after creation.",
    "cc.placeholder.slug": "atlas-software-sarl",
    "cc.field.sector": "Sector",
    "cc.placeholder.sector": "SaaS, fintech, BPO…",
    "cc.field.headcount": "Headcount",
    "cc.field.headcountHint": "A number. Drives the thresholds at 50 and 250.",
    "cc.placeholder.headcount": "42",
    "cc.field.domain": "Website domain",
    "cc.field.domainHint":
      "Used for the perimeter scan — TLS, security headers, SPF/DKIM/DMARC. Paste a full URL and it is stripped.",
    "cc.placeholder.domain": "atlas.ma",

    "cc.section.legal": "Moroccan legal identity",
    "cc.section.legalNote": "fills DPAs and CNDP forms",
    "cc.field.rc": "RC number",
    "cc.placeholder.rc": "123456",
    "cc.field.ice": "ICE",
    "cc.placeholder.ice": "001234567000012",
    "cc.field.ifNumber": "IF number",
    "cc.placeholder.ifNumber": "40212345",
    "cc.field.ifNumberHint": "Captured at creation only — the update contract does not expose it yet.",
    "cc.field.signatory": "Signatory title",
    "cc.field.signatoryHint": "Prefills generated agreements. Also creation-only.",
    "cc.placeholder.signatory": "Directeur Général",
    "cc.field.address": "Registered address",
    "cc.placeholder.address": "12 rue Ibn Batouta, Casablanca 20000",

    "cc.section.contact": "Contact",
    "cc.section.contactNote": "who receives the findings",
    "cc.field.contactName": "Contact name",
    "cc.placeholder.contactName": "Sara Benali",
    "cc.field.contactEmail": "Contact email",
    "cc.placeholder.contactEmail": "sara@atlas.ma",

    "cc.section.markets": "Who you sell to",
    "cc.section.marketsNote": "drives the transfer layer",
    "cc.field.markets": "Export markets",
    "cc.field.marketsHint":
      "Press Enter or comma to add. Any market here implies data crossing the border — the engine treats a declared market as a transfer.",
    "cc.placeholder.markets": "France, Spain, Germany…",
    "cc.aria.addMarket": "Add an export market",
    "cc.aria.removeMarket": "Remove {value}",

    "cc.section.operate": "How you operate",
    "cc.section.operateNote": "residency and commercial tier",
    "cc.field.hostingCountry": "Data hosting country",
    "cc.hint.hostingMorocco":
      "Hosted in Morocco — no transfer basis needed for the data itself.",
    "cc.hint.hostingAdequate":
      "On the CNDP adequacy list — a transfer is lower friction, but your processor agreement is still required.",
    "cc.hint.hostingNotAdequate":
      "Not on the CNDP adequacy list — a transfer basis (authorisation or SCCs) is required.",
    "cc.field.hostingRegion": "Hosting region",
    "cc.field.hostingRegionHint": "e.g. eu-west-3, ma-casablanca-1.",
    "cc.placeholder.hostingRegion": "eu-west-3",
    "cc.field.engagement": "Engagement tier",
    "cc.field.engagementHint": "Commercial context only — it does not change scope.",
    "cc.field.notes": "Internal notes",
    "cc.field.notesHint":
      "Visible to your team only. Stored, but not returned by the current client response.",
    "cc.placeholder.notes": "Referred by the bank. First questionnaire due end of month.",

    "cc.engagement.readinessCheck": "Readiness check",
    "cc.engagement.readinessProgram": "Readiness program",
    "cc.engagement.retainer": "Retainer",

    "cc.countryGroup.morocco": "Morocco",
    "cc.countryGroup.adequate": "On the CNDP adequacy list",
    "cc.countryGroup.notAdequate": "Not on the adequacy list — transfer basis required",

    "cc.section.gates": "Which obligations apply to you",
    "cc.section.gatesNote": "every answer changes the scope",
    "cc.gates.intro":
      "Answer honestly rather than defensively. A wrong “no” silences an obligation the client genuinely has — which is the finding an auditor or a buyer’s security team catches first. Everything here can be corrected later without recreating the client.",
    "cc.gate.notReadBack": "not read back",
    "cc.gate.notReadBackTitle":
      "Stored with the client and read by the assessment engine, but the current list/detail response does not return it yet.",

    "cc.gateGroup.data.title": "Data you process",
    "cc.gateGroup.data.note": "the privacy layer",
    "cc.gateGroup.operate.title": "How you operate",
    "cc.gateGroup.operate.note": "availability and integrity",
    "cc.gateGroup.legal.title": "Moroccan legal status",
    "cc.gateGroup.legal.note": "Loi 05-20 reference",
    "cc.gateGroup.reach.title": "Cross-border reach",
    "cc.gateGroup.reach.note": "the transfer layer",
    "cc.gateGroup.gdpr.title": "Your role under GDPR",
    "cc.gateGroup.gdpr.note": "one article each",
    "cc.gateGroup.payments.title": "Payments",
    "cc.gateGroup.payments.note": "PCI DSS",

    "cc.gate.handles_personal_data.label": "You process personal data at all",
    "cc.gate.handles_personal_data.help":
      "Any personal data whatsoever — customer names, email addresses, employee records. Switches on the GDPR and SOC 2 privacy criteria and brings ISO 27701 into scope.",
    "cc.gate.handles_personal_data.chip": "personal data",
    "cc.gate.handles_sensitive_data.label": "Sensitive categories",
    "cc.gate.handles_sensitive_data.help":
      "Health, biometric, genetic, religious or criminal-offence data (Loi 09-08 art. 1). Adds the CNDP sensitive-data authorisation controls and GDPR art. 9.",
    "cc.gate.handles_sensitive_data.chip": "sensitive data",
    "cc.gate.handles_cin.label": "You store the Moroccan CIN number",
    "cc.gate.handles_cin.help":
      "The national identity number on a carte nationale. Requires prior CNDP authorisation before processing (Loi 09-08 art. 12).",
    "cc.gate.handles_cin.chip": "CIN",
    "cc.gate.has_cloud.label": "You run workloads on cloud infrastructure",
    "cc.gate.has_cloud.help":
      "Any hosted infrastructure — AWS, Azure, OVH, a rented VPS. Switches on the SOC 2 Availability criteria plus ISO 27017 and ISO 27018.",
    "cc.gate.has_cloud.chip": "cloud",
    "cc.gate.has_source_code.label": "You build software you operate yourself",
    "cc.gate.has_source_code.help":
      "You write the code that runs the service. Switches on the SOC 2 Processing Integrity criteria and the NIST CSF engineering controls.",
    "cc.gate.has_source_code.chip": "source code",
    "cc.gate.has_employees.label": "You have employees",
    "cc.gate.has_employees.help":
      "Employment-conditioned obligations switch on: onboarding screening, acceptable use, security awareness.",
    "cc.gate.has_employees.chip": "employees",
    "cc.gate.hosts_within_morocco.label": "Your data stays in Morocco",
    "cc.gate.hosts_within_morocco.help":
      "Everything is hosted inside Morocco. Narrows scope: it removes the cross-border transfer condition that would otherwise apply wherever it is written.",
    "cc.gate.hosts_within_morocco.chip": "MA-hosted",
    "cc.gate.is_public_entity.label": "Public body or state-owned (Loi 05-20 art. 1)",
    "cc.gate.is_public_entity.help":
      "A public administration, an établissement public, or a company under state control. Adds the DNSSI reference controls.",
    "cc.gate.is_public_entity.chip": "public body",
    "cc.gate.is_iiv.label": "Designated vital infrastructure (OIV)",
    "cc.gate.is_iiv.help":
      "An operator of vital importance. Loi 05-20 applies in full, and part of the obligation falls outside what this platform assesses — we say so rather than score it.",
    "cc.gate.is_iiv.chip": "OIV",
    "cc.gate.transfers_abroad.label": "Data leaves Morocco",
    "cc.gate.transfers_abroad.help":
      "A processor abroad, a group entity abroad, or an EU customer whose data you hold. Triggers GDPR chapter V and Loi 09-08 art. 5 transfer controls. Declaring an export market also sets this.",
    "cc.gate.transfers_abroad.chip": "transfer",
    "cc.gate.offers_to_eu_without_establishment.label":
      "You sell into the EU with no EU establishment",
    "cc.gate.offers_to_eu_without_establishment.help":
      "Goods or services offered to people in the EU, with no EU entity. GDPR applies and art. 27 requires an EU representative.",
    "cc.gate.offers_to_eu_without_establishment.chip": "EU reach",
    "cc.gate.processes_children_data.label": "You process children's data",
    "cc.gate.processes_children_data.help":
      "Information-society services offered directly to a child. Adds the GDPR art. 8 consent and age-verification controls.",
    "cc.gate.processes_children_data.chip": "children",
    "cc.gate.is_joint_controller.label": "You are a joint controller",
    "cc.gate.is_joint_controller.help":
      "You determine processing purposes jointly with another organisation. Adds the GDPR art. 26 arrangement controls.",
    "cc.gate.is_joint_controller.chip": "joint controller",
    "cc.gate.is_group_with_binding_corporate_rules.label":
      "You rely on binding corporate rules",
    "cc.gate.is_group_with_binding_corporate_rules.help":
      "Intra-group transfers covered by approved binding corporate rules. Adds the GDPR art. 47 controls.",
    "cc.gate.is_group_with_binding_corporate_rules.chip": "BCR",
    "cc.gate.accepts_card_present_payments.label": "You take physical card payments",
    "cc.gate.accepts_card_present_payments.help":
      "A card terminal in a shop or at a reception desk. Switches on the PCI DSS physical-terminal controls. Card payments taken only through a hosted checkout do not count.",
    "cc.gate.accepts_card_present_payments.chip": "card-present",

    /* Obligation-area pills shown in the scope preview. The English values are
       the canonical identifiers `obligationsOf()` returns (shared with the
       client list, where they double as the dedup key), so EN renders the exact
       same text as before and only FR differs. */
    "cc.obligation.gdpr": "GDPR",
    "cc.obligation.soc2Privacy": "SOC 2 privacy (P)",
    "cc.obligation.iso27701": "ISO 27701",
    "cc.obligation.soc3": "SOC 3",
    "cc.obligation.loi0908Art1": "Loi 09-08 art. 1",
    "cc.obligation.gdprArt9": "GDPR art. 9",
    "cc.obligation.cndpPriorAuthorisation": "CNDP prior authorisation (art. 12)",
    "cc.obligation.soc2Availability": "SOC 2 Availability (A1)",
    "cc.obligation.iso27017": "ISO 27017",
    "cc.obligation.iso27018": "ISO 27018",
    "cc.obligation.soc2ProcessingIntegrity": "SOC 2 Processing Integrity (PI1)",
    "cc.obligation.nistCsf": "NIST CSF 2.0",
    "cc.obligation.nistCsfEmployment": "NIST CSF 2.0 employment controls",
    "cc.obligation.loi0520": "Loi 05-20",
    "cc.obligation.loi0520Oiv": "Loi 05-20 (OIV)",
    "cc.obligation.gdprChapterV": "GDPR Chapter V",
    "cc.obligation.loi0908Art5": "Loi 09-08 art. 5",
    "cc.obligation.gdprArt27": "GDPR art. 27",
    "cc.obligation.gdprArt8": "GDPR art. 8",
    "cc.obligation.gdprArt26": "GDPR art. 26",
    "cc.obligation.gdprArt47": "GDPR art. 47",
    "cc.obligation.pciPhysicalTerminal": "PCI DSS 4.0 physical terminal",

    "cc.sidebar.title": "Scope preview",
    "cc.sidebar.areaOne": "obligation area",
    "cc.sidebar.areaMany": "obligation areas",
    "cc.sidebar.inScope": "in scope",
    "cc.sidebar.empty":
      "No obligation areas selected. This client would be assessed on the baseline security controls only.",
    "cc.sidebar.answers": "Answers that add scope",
    "cc.sidebar.library": "Library",
    "cc.sidebar.frameworks": "{count} frameworks",
    "cc.sidebar.frameworksOne": "1 framework",
    "cc.sidebar.controls": "Controls",
    "cc.sidebar.noteBefore":
      "This is not a framework count. The engine resolves applicability",
    "cc.sidebar.noteEmphasis": "per control",
    "cc.sidebar.noteAfter":
      "against these answers, and controls that do not apply are excluded from the score rather than counted as failures. The exact list appears on the client’s dashboard once it exists.",
    "cc.sidebar.scanNow": "Run the perimeter scan on create",
    "cc.sidebar.scanHint": "TLS, headers and email authentication for {domain}.",
    "cc.sidebar.scanHintNoDomain": "Add a domain to enable this.",

    "cc.footerNote":
      "Scope changes are audited. You can correct any answer later from the client page.",
    "cc.scanningNotice":
      "Client created. Scanning {domain} — TLS, headers, email authentication…",
    "cc.cancel": "Cancel",
    "cc.create": "Create client",
    "cc.creating": "Creating…",
    "cc.scanning": "Scanning…",

    "cc.error.slugTaken":
      "A client with the slug “{slug}” already exists in this workspace. Change the company name, or set an explicit slug.",
    "cc.error.rejected": "The server rejected a field: {error}",
    "cc.error.create": "Could not create the client.",
    "cc.valid.nameShort": "Enter at least 2 characters.",
    "cc.valid.domainSpace": "A hostname cannot contain spaces.",
    "cc.valid.domainShape":
      "Enter a bare hostname such as atlas.ma — no scheme, path or port.",
    "cc.valid.email": "That does not look like an email address.",
  },

  fr: {
    /* ══════════════════════════════════════════════════════════════════
       TIROIR DE CONTRÔLE
       ══════════════════════════════════════════════════════════════════ */
    "cd.summary": "{gap} écarts · {partial} partiels · {notAssessed} non évalués",
    "cd.recalculate": "Recalculer",
    "cd.recalculateTitle":
      "Recalculer les états de contrôle à partir des scans, constats, politiques et expositions CVE",
    "cd.close": "Fermer",
    "cd.tab.all": "Tous les contrôles",
    "cd.tab.gap": "Écarts ouverts",
    "cd.tab.partial": "Partiels",
    "cd.tab.notAssessed": "Non évalués",
    "cd.loading": "Chargement des contrôles…",
    "cd.empty": "Aucun contrôle dans ce filtre.",
    "cd.error.load": "Impossible de charger les contrôles",
    "cd.error.save": "Impossible d'enregistrer le verdict",
    "cd.error.reconcile": "Le recalcul a échoué",
    "cd.section.requirement": "Exigence",
    "cd.section.why": "Pourquoi cet état",
    "cd.section.signals": "Signaux de preuve",
    "cd.section.evidence": "Preuves attendues par l'auditeur",
    "cd.section.note": "Note consignée",
    "cd.section.verdict": "Poser le verdict",
    "cd.lastBy": "— dernière décision : {name}",
    "cd.verdictNote":
      "Un verdict manuel est enregistré à votre nom et n'est jamais écrasé par les signaux automatiques. Les constats contradictoires restent visibles pour revue ; un réviseur doit réévaluer explicitement le contrôle.",
    "cd.verdict.implemented": "Mise en œuvre",
    "cd.verdict.partial": "Partiel",
    "cd.verdict.gap": "Écart",
    "cd.verdict.notApplicable": "N/A",
    "cd.source.monitor": "Surveillance de configuration",
    "cd.source.activeCheck": "Moteur de contrôles actifs",
    "cd.source.cve": "CVE / KEV",
    "cd.source.offensive": "Constat spécialisé",
    "cd.source.policy": "Politique",
    "cd.source.manual": "Manuel",

    /* ══════════════════════════════════════════════════════════════════
       PANNEAU DES ACTIFS VÉRIFIÉS
       ══════════════════════════════════════════════════════════════════ */
    "vap.title": "Actifs vérifiés",
    "vap.lede":
      "Un hôte ne peut être scanné qu'une fois la maîtrise de cet hôte prouvée. Publiez l'enregistrement ci-dessous et nous le vérifierons.",
    "vap.refresh": "Actualiser",
    "vap.scopeLink": "Définir le périmètre d’autorisation du scan",
    "vap.hostname": "Nom d'hôte",
    "vap.hostnamePlaceholder": "app.example.ma",
    "vap.method": "Méthode de preuve",
    "vap.method.dns": "Enregistrement TXT DNS",
    "vap.method.http": "Fichier HTTP",
    "vap.method.dnsShort": "TXT DNS",
    "vap.method.httpShort": "Fichier HTTP",
    "vap.getProof": "Obtenir la preuve",
    "vap.adding": "Ajout…",
    "vap.publishThenVerify": "Publiez ceci, puis vérifiez",
    "vap.record": "Enregistrement",
    "vap.fileUrl": "URL du fichier",
    "vap.value": "Valeur",
    "vap.propagation":
      "La propagation DNS peut prendre quelques minutes. La vérification peut être relancée sans risque.",
    "vap.checkNow": "Vérifier maintenant",
    "vap.checking": "Vérification…",
    "vap.verify": "Vérifier",
    "vap.verifyAria": "Vérifier la propriété de {hostname}",
    "vap.verified": "Vérifié",
    "vap.expired": "Preuve expirée",
    "vap.notVerified": "Non vérifié",
    "vap.listAria": "Actifs vérifiés",
    "vap.loading": "Chargement des actifs…",
    "vap.emptyTitle": "Aucun actif pour l'instant.",
    "vap.emptyBody":
      "Ajoutez un nom d'hôte ci-dessus pour commencer. Le scan reste désactivé pour un hôte tant que sa preuve n'est pas vérifiée.",
    "vap.verifiedMsg": "{hostname} vérifié. Il peut désormais être scanné.",
    "vap.notFound": "La preuve n'a pas encore été trouvée.",
    "vap.error.load": "Impossible de charger les actifs vérifiés.",
    "vap.error.add": "Impossible d'enregistrer cet hôte.",
    "vap.error.verify": "La vérification a échoué.",

    /* ══════════════════════════════════════════════════════════════════
       PANNEAU DE L'AGENT — le copilote
       ══════════════════════════════════════════════════════════════════ */
    "agent.title": "Agent de conformité",
    "agent.groundedIn": "ancré sur {client}",
    "agent.noClient": "aucun client sélectionné",
    "agent.clear": "Effacer la conversation",
    "agent.esc": "Échap",
    "agent.emptyTitle": "Les réponses proviennent uniquement de vos données enregistrées",
    "agent.emptyBody":
      "Chaque affirmation est rattachée à un contrôle, à un contrôle de configuration ou à un score. Si les données ne permettent pas de répondre, l'agent le dit au lieu d'improviser.",
    "agent.suggestions": "Essayez de demander",
    "agent.noClientBody":
      "Créez d'abord un client. Sans dossier de conformité, l'agent n'a rien sur quoi raisonner.",
    "agent.limitedData": "données limitées",
    "agent.polished": "reformulé",
    "agent.reading": "lecture de votre dossier de conformité",
    "agent.placeholder": "Interrogez les écarts, la préparation, les surveillances…",
    "agent.placeholderNoClient": "Sélectionnez d'abord un client",
    "agent.send": "Envoyer",
    "agent.footer": "ancré sur vos données · sourcé · n'invente jamais un contrôle conforme",
    "agent.errorRequest": "La requête a échoué",

    /* ══════════════════════════════════════════════════════════════════
       CRÉATION D'UN CLIENT
       ══════════════════════════════════════════════════════════════════ */
    "cc.title": "Ajouter un client",
    "cc.subtitle":
      "Vos réponses ci-dessous déterminent les référentiels et les contrôles applicables. Rien ici n'est un avis juridique : c'est le périmètre que nous évaluerons.",
    "cc.dialogAria": "Ajouter un client",
    "cc.close": "Fermer",

    "cc.section.company": "Entreprise",
    "cc.section.companyNote": "ce qui figurera sur le rapport",
    "cc.field.legalName": "Raison sociale",
    "cc.field.legalNameHint": "Exactement telle qu'elle figure au registre de commerce.",
    "cc.placeholder.legalName": "Atlas Software SARL",
    "cc.field.slug": "Identifiant d'espace de travail (facultatif)",
    "cc.field.slugHintUsed":
      "Utilisé dans les URL et les exports : {slug}. Non modifiable après création.",
    "cc.field.slugHintDerived":
      "Dérivé de la raison sociale. Non modifiable après création.",
    "cc.placeholder.slug": "atlas-software-sarl",
    "cc.field.sector": "Secteur",
    "cc.placeholder.sector": "SaaS, fintech, BPO…",
    "cc.field.headcount": "Effectif",
    "cc.field.headcountHint": "Un nombre. Détermine les seuils à 50 et 250.",
    "cc.placeholder.headcount": "42",
    "cc.field.domain": "Domaine du site web",
    "cc.field.domainHint":
      "Utilisé pour le scan de périmètre — TLS, en-têtes de sécurité, SPF/DKIM/DMARC. Collez une URL complète : elle est nettoyée.",
    "cc.placeholder.domain": "atlas.ma",

    "cc.section.legal": "Identité légale marocaine",
    "cc.section.legalNote": "alimente les DPA et les formulaires CNDP",
    "cc.field.rc": "Numéro RC",
    "cc.placeholder.rc": "123456",
    "cc.field.ice": "ICE",
    "cc.placeholder.ice": "001234567000012",
    "cc.field.ifNumber": "Numéro IF",
    "cc.placeholder.ifNumber": "40212345",
    "cc.field.ifNumberHint":
      "Capturé à la création uniquement — le contrat de mise à jour ne l'expose pas encore.",
    "cc.field.signatory": "Fonction du signataire",
    "cc.field.signatoryHint":
      "Préremplit les conventions générées. Également limité à la création.",
    "cc.placeholder.signatory": "Directeur Général",
    "cc.field.address": "Adresse du siège",
    "cc.placeholder.address": "12 rue Ibn Batouta, Casablanca 20000",

    "cc.section.contact": "Contact",
    "cc.section.contactNote": "qui reçoit les constats",
    "cc.field.contactName": "Nom du contact",
    "cc.placeholder.contactName": "Sara Benali",
    "cc.field.contactEmail": "E-mail du contact",
    "cc.placeholder.contactEmail": "sara@atlas.ma",

    "cc.section.markets": "À qui vous vendez",
    "cc.section.marketsNote": "détermine la couche de transfert",
    "cc.field.markets": "Marchés d'export",
    "cc.field.marketsHint":
      "Appuyez sur Entrée ou sur la virgule pour ajouter. Tout marché indiqué ici implique un franchissement de frontière — le moteur traite un marché déclaré comme un transfert.",
    "cc.placeholder.markets": "France, Espagne, Allemagne…",
    "cc.aria.addMarket": "Ajouter un marché d'export",
    "cc.aria.removeMarket": "Retirer {value}",

    "cc.section.operate": "Votre mode de fonctionnement",
    "cc.section.operateNote": "résidence des données et palier commercial",
    "cc.field.hostingCountry": "Pays d'hébergement des données",
    "cc.hint.hostingMorocco":
      "Hébergé au Maroc — aucune base de transfert nécessaire pour les données elles-mêmes.",
    "cc.hint.hostingAdequate":
      "Sur la liste d'adéquation de la CNDP — le transfert est plus fluide, mais votre accord de sous-traitance reste obligatoire.",
    "cc.hint.hostingNotAdequate":
      "Hors de la liste d'adéquation de la CNDP — une base de transfert (autorisation ou clauses contractuelles types) est requise.",
    "cc.field.hostingRegion": "Région d'hébergement",
    "cc.field.hostingRegionHint": "par ex. eu-west-3, ma-casablanca-1.",
    "cc.placeholder.hostingRegion": "eu-west-3",
    "cc.field.engagement": "Palier de mission",
    "cc.field.engagementHint":
      "Contexte commercial uniquement — cela ne change pas le périmètre.",
    "cc.field.notes": "Notes internes",
    "cc.field.notesHint":
      "Visibles par votre équipe uniquement. Stockées, mais non renvoyées par la réponse client actuelle.",
    "cc.placeholder.notes":
      "Recommandé par la banque. Premier questionnaire attendu en fin de mois.",

    "cc.engagement.readinessCheck": "Diagnostic de préparation",
    "cc.engagement.readinessProgram": "Programme de préparation",
    "cc.engagement.retainer": "Forfait suivi",

    "cc.countryGroup.morocco": "Maroc",
    "cc.countryGroup.adequate": "Sur la liste d'adéquation de la CNDP",
    "cc.countryGroup.notAdequate":
      "Hors liste d'adéquation — base de transfert requise",

    "cc.section.gates": "Quelles obligations s'appliquent à vous",
    "cc.section.gatesNote": "chaque réponse change le périmètre",
    "cc.gates.intro":
      "Répondez honnêtement plutôt que prudemment. Un « non » erroné fait taire une obligation que le client a réellement — et c'est précisément le constat qu'un auditeur ou l'équipe sécurité d'un acheteur relève en premier. Tout ici reste corrigeable sans recréer le client.",
    "cc.gate.notReadBack": "non renvoyé",
    "cc.gate.notReadBackTitle":
      "Stocké avec le client et lu par le moteur d'évaluation, mais la réponse liste/détail actuelle ne le renvoie pas encore.",

    "cc.gateGroup.data.title": "Données que vous traitez",
    "cc.gateGroup.data.note": "la couche vie privée",
    "cc.gateGroup.operate.title": "Votre mode de fonctionnement",
    "cc.gateGroup.operate.note": "disponibilité et intégrité",
    "cc.gateGroup.legal.title": "Statut légal marocain",
    "cc.gateGroup.legal.note": "référence Loi 05-20",
    "cc.gateGroup.reach.title": "Portée transfrontalière",
    "cc.gateGroup.reach.note": "la couche de transfert",
    "cc.gateGroup.gdpr.title": "Votre rôle au titre du RGPD",
    "cc.gateGroup.gdpr.note": "un article chacun",
    "cc.gateGroup.payments.title": "Paiements",
    "cc.gateGroup.payments.note": "PCI DSS",

    "cc.gate.handles_personal_data.label":
      "Vous traitez des données personnelles, même marginalement",
    "cc.gate.handles_personal_data.help":
      "Toute donnée personnelle, sans exception — noms de clients, adresses e-mail, dossiers du personnel. Active les critères de confidentialité du RGPD et de SOC 2 et fait entrer ISO 27701 dans le périmètre.",
    "cc.gate.handles_personal_data.chip": "données personnelles",
    "cc.gate.handles_sensitive_data.label": "Catégories sensibles",
    "cc.gate.handles_sensitive_data.help":
      "Données de santé, biométriques, génétiques, religieuses ou relatives à des infractions (Loi 09-08 art. 1). Ajoute les contrôles d'autorisation CNDP pour données sensibles et l'art. 9 du RGPD.",
    "cc.gate.handles_sensitive_data.chip": "données sensibles",
    "cc.gate.handles_cin.label": "Vous conservez le numéro de CIN marocain",
    "cc.gate.handles_cin.help":
      "Le numéro d'identité nationale figurant sur la carte nationale. Exige une autorisation préalable de la CNDP avant tout traitement (Loi 09-08 art. 12).",
    "cc.gate.handles_cin.chip": "CIN",
    "cc.gate.has_cloud.label": "Vous exécutez des charges sur une infrastructure cloud",
    "cc.gate.has_cloud.help":
      "Toute infrastructure hébergée — AWS, Azure, OVH, un VPS loué. Active les critères de disponibilité de SOC 2 ainsi qu'ISO 27017 et ISO 27018.",
    "cc.gate.has_cloud.chip": "cloud",
    "cc.gate.has_source_code.label": "Vous développez le logiciel que vous exploitez",
    "cc.gate.has_source_code.help":
      "Vous écrivez le code qui fait tourner le service. Active les critères d'intégrité de traitement de SOC 2 et les contrôles d'ingénierie du NIST CSF.",
    "cc.gate.has_source_code.chip": "code source",
    "cc.gate.has_employees.label": "Vous employez du personnel",
    "cc.gate.has_employees.help":
      "Les obligations liées à l'emploi s'activent : contrôle à l'embauche, usage acceptable, sensibilisation à la sécurité.",
    "cc.gate.has_employees.chip": "salariés",
    "cc.gate.hosts_within_morocco.label": "Vos données restent au Maroc",
    "cc.gate.hosts_within_morocco.help":
      "Tout est hébergé au Maroc. Cela restreint le périmètre : la condition de transfert transfrontalier, qui s'appliquerait sinon partout où elle est écrite, disparaît.",
    "cc.gate.hosts_within_morocco.chip": "hébergé au Maroc",
    "cc.gate.is_public_entity.label":
      "Organisme public ou à capitaux publics (Loi 05-20 art. 1)",
    "cc.gate.is_public_entity.help":
      "Une administration, un établissement public ou une société sous contrôle de l'État. Ajoute les contrôles de référence DNSSI.",
    "cc.gate.is_public_entity.chip": "organisme public",
    "cc.gate.is_iiv.label": "Infrastructure vitale désignée (OIV)",
    "cc.gate.is_iiv.help":
      "Un opérateur d'importance vitale. La Loi 05-20 s'applique intégralement, et une partie de l'obligation sort de ce que la plateforme évalue — nous le disons plutôt que de la noter.",
    "cc.gate.is_iiv.chip": "OIV",
    "cc.gate.transfers_abroad.label": "Les données quittent le Maroc",
    "cc.gate.transfers_abroad.help":
      "Un sous-traitant à l'étranger, une entité du groupe à l'étranger, ou un client européen dont vous détenez les données. Déclenche le chapitre V du RGPD et les contrôles de transfert de la Loi 09-08 art. 5. Déclarer un marché d'export active aussi ce fait.",
    "cc.gate.transfers_abroad.chip": "transfert",
    "cc.gate.offers_to_eu_without_establishment.label":
      "Vous vendez dans l'UE sans établissement dans l'UE",
    "cc.gate.offers_to_eu_without_establishment.help":
      "Biens ou services proposés à des personnes dans l'UE sans entité européenne. Le RGPD s'applique et l'art. 27 impose un représentant dans l'UE.",
    "cc.gate.offers_to_eu_without_establishment.chip": "portée UE",
    "cc.gate.processes_children_data.label": "Vous traitez des données d'enfants",
    "cc.gate.processes_children_data.help":
      "Services de la société de l'information proposés directement à un enfant. Ajoute les contrôles de consentement et de vérification d'âge de l'art. 8 du RGPD.",
    "cc.gate.processes_children_data.chip": "enfants",
    "cc.gate.is_joint_controller.label": "Vous êtes responsable conjoint du traitement",
    "cc.gate.is_joint_controller.help":
      "Vous déterminez les finalités du traitement conjointement avec une autre organisation. Ajoute les contrôles d'accord de l'art. 26 du RGPD.",
    "cc.gate.is_joint_controller.chip": "responsable conjoint",
    "cc.gate.is_group_with_binding_corporate_rules.label":
      "Vous vous appuyez sur des règles d'entreprise contraignantes",
    "cc.gate.is_group_with_binding_corporate_rules.help":
      "Transferts intragroupe couverts par des règles d'entreprise contraignantes approuvées. Ajoute les contrôles de l'art. 47 du RGPD.",
    "cc.gate.is_group_with_binding_corporate_rules.chip": "BCR",
    "cc.gate.accepts_card_present_payments.label":
      "Vous encaissez des paiements par carte physique",
    "cc.gate.accepts_card_present_payments.help":
      "Un terminal de paiement en boutique ou à l'accueil. Active les contrôles PCI DSS propres aux terminaux physiques. Les paiements pris uniquement via une page de paiement hébergée ne comptent pas.",
    "cc.gate.accepts_card_present_payments.chip": "carte présente",

    /* Pastilles de domaines d'obligation. GDPR reste « RGPD » en français. */
    "cc.obligation.gdpr": "RGPD",
    "cc.obligation.soc2Privacy": "SOC 2 confidentialité (P)",
    "cc.obligation.iso27701": "ISO 27701",
    "cc.obligation.soc3": "SOC 3",
    "cc.obligation.loi0908Art1": "Loi 09-08 art. 1",
    "cc.obligation.gdprArt9": "RGPD art. 9",
    "cc.obligation.cndpPriorAuthorisation": "Autorisation préalable CNDP (art. 12)",
    "cc.obligation.soc2Availability": "SOC 2 disponibilité (A1)",
    "cc.obligation.iso27017": "ISO 27017",
    "cc.obligation.iso27018": "ISO 27018",
    "cc.obligation.soc2ProcessingIntegrity": "SOC 2 intégrité de traitement (PI1)",
    "cc.obligation.nistCsf": "NIST CSF 2.0",
    "cc.obligation.nistCsfEmployment": "NIST CSF 2.0 — contrôles liés à l'emploi",
    "cc.obligation.loi0520": "Loi 05-20",
    "cc.obligation.loi0520Oiv": "Loi 05-20 (OIV)",
    "cc.obligation.gdprChapterV": "RGPD chapitre V",
    "cc.obligation.loi0908Art5": "Loi 09-08 art. 5",
    "cc.obligation.gdprArt27": "RGPD art. 27",
    "cc.obligation.gdprArt8": "RGPD art. 8",
    "cc.obligation.gdprArt26": "RGPD art. 26",
    "cc.obligation.gdprArt47": "RGPD art. 47",
    "cc.obligation.pciPhysicalTerminal": "PCI DSS 4.0 — terminal physique",

    "cc.sidebar.title": "Aperçu du périmètre",
    "cc.sidebar.areaOne": "domaine d'obligation",
    "cc.sidebar.areaMany": "domaines d'obligation",
    "cc.sidebar.inScope": "dans le périmètre",
    "cc.sidebar.empty":
      "Aucun domaine d'obligation sélectionné. Ce client serait évalué sur les contrôles de sécurité de base uniquement.",
    "cc.sidebar.answers": "Réponses qui élargissent le périmètre",
    "cc.sidebar.library": "Bibliothèque",
    "cc.sidebar.frameworks": "{count} référentiels",
    "cc.sidebar.frameworksOne": "1 référentiel",
    "cc.sidebar.controls": "Contrôles",
    "cc.sidebar.noteBefore":
      "Ce n'est pas un nombre de référentiels. Le moteur résout l'applicabilité",
    "cc.sidebar.noteEmphasis": "contrôle par contrôle",
    "cc.sidebar.noteAfter":
      "au regard de ces réponses, et les contrôles non applicables sortent du score au lieu d'être comptés comme des échecs. La liste exacte apparaît sur le tableau de bord du client dès qu'il existe.",
    "cc.sidebar.scanNow": "Lancer le scan de périmètre à la création",
    "cc.sidebar.scanHint": "TLS, en-têtes et authentification e-mail pour {domain}.",
    "cc.sidebar.scanHintNoDomain": "Ajoutez un domaine pour activer cette option.",

    "cc.footerNote":
      "Les changements de périmètre sont audités. Vous pouvez corriger toute réponse plus tard depuis la page du client.",
    "cc.scanningNotice":
      "Client créé. Scan de {domain} — TLS, en-têtes, authentification e-mail…",
    "cc.cancel": "Annuler",
    "cc.create": "Créer le client",
    "cc.creating": "Création…",
    "cc.scanning": "Scan en cours…",

    "cc.error.slugTaken":
      "Un client avec l'identifiant « {slug} » existe déjà dans cet espace de travail. Modifiez la raison sociale ou définissez un identifiant explicite.",
    "cc.error.rejected": "Le serveur a rejeté un champ : {error}",
    "cc.error.create": "Impossible de créer le client.",
    "cc.valid.nameShort": "Saisissez au moins 2 caractères.",
    "cc.valid.domainSpace": "Un nom d'hôte ne peut pas contenir d'espace.",
    "cc.valid.domainShape":
      "Saisissez un nom d'hôte seul, par exemple atlas.ma — sans schéma, chemin ni port.",
    "cc.valid.email": "Cela ne ressemble pas à une adresse e-mail.",
  },
});
