/**
 * Integrations console: the 13 wired data sources.
 *
 * WHY THIS MODULE EXISTS AND WHAT IT DOES NOT DUPLICATE
The catalogue, the check counts and the connection state all come from
`GET /api/integrations` at request time — they are not written down here and must
never be. What IS local is the human copy: the one-line "what this evidences"
summary and the IAM grant guidance for each provider.

The API also returns English `value` / `permissions` prose. That text is the
canonical source for non-UI consumers, but rendering it inside a French interface
would be exactly the partial-translation defect this release removes. So the UI
carries its own localized copy keyed `int.p.<provider>.<field>`, and
`tests/test_integrations_copy.py` asserts that every provider id in
`integration_catalog.PROVIDER_IDS` has an `int.p.<id>.name` key in BOTH locales —
a provider added on the backend without copy here fails the suite instead of
reaching a user as a raw key.

Vocabulary follows `core.ts`: "Not Connected" / "Awaiting Source", "Recalculate
Posture", "Audit Package". French uses "dossier d'audit" where French is correct.
 */

import { defineMessages } from "./define";

export const integrations = defineMessages({
  en: {
    /* ══════════════════════════════════════════════════════════════════
       PAGE HEADER
       ══════════════════════════════════════════════════════════════════ */
    "int.eyebrow": "Program · Data sources",
    "int.title": "Integrations",
    "int.lead":
      "Every automated control in this workspace is evidenced by a read-only connection to a system you already run. Connect a source and its checks start reporting a real posture; leave it unconnected and its checks read Awaiting Source — never passing.",
    "int.system.title": "Platform services",
    "int.system.lead": "Runtime configuration is checked by the server. Missing credentials are shown as unconfigured, never as connected.",
    "int.system.testEmail": "Send test email",
    "int.system.testmailTest": "Testmail inbox test",
    "int.system.configured": "Configured",
    "int.system.partial": "Partial",
    "int.system.missing": "Not configured",
    "int.system.loading": "Loading service status…",
    "int.system.testing": "Sending…",
    "int.system.testSent": "Test message accepted by SMTP",
    "int.system.unavailable": "Service configuration unavailable",

    "int.kpi.providers": "Wired sources",
    "int.kpi.providersHint": "Across {categories} categories",
    "int.kpi.checks": "Automated checks",
    "int.kpi.checksHint": "Derived from the check catalogue, not a static list",
    "int.kpi.connected": "Connected",
    "int.kpi.connectedHint": "{count} awaiting a source",
    "int.kpi.connectedAll": "Every source connected",
    "int.kpi.credentialless": "No credential needed",
    "int.kpi.credentiallessHint": "Public-domain checks run with zero setup",

    /* ══════════════════════════════════════════════════════════════════
       FILTERS
       ══════════════════════════════════════════════════════════════════ */
    "int.filter.all": "All sources",
    "int.connectionFilter.label": "Filter integrations by connection health",
    "int.connectionFilter.all": "All sources · {count}",
    "int.connectionFilter.connected": "Connected · {count}",
    "int.connectionFilter.attention": "Needs attention · {count}",
    "int.connectionFilter.available": "Available · {count}",
    "int.cat.cloud": "Cloud",
    "int.cat.identity": "Identity",
    "int.cat.code": "Source code",
    "int.cat.kubernetes": "Kubernetes",
    "int.cat.mdm": "Endpoints",
    "int.cat.database": "Databases",
    "int.cat.network": "Network & edge",
    "int.cat.cicd": "CI/CD",
    "int.search.label": "Find a source",
    "int.search.placeholder": "Search by name, category or provider…",
    "int.search.aria": "Search integrations",

    /* ══════════════════════════════════════════════════════════════════
       PROVIDER LIST
       ══════════════════════════════════════════════════════════════════ */
    "int.list.title": "Source catalogue",
    "int.list.subtitle": "{shown} of {total} sources · {checks} checks",
    "int.card.checks": "{count} checks",
    "int.card.checksOne": "1 check",
    "int.card.select": "Show setup for {provider}",
    "int.card.selected": "Selected",

    "int.status.connected": "Connected",
    "int.status.healthy": "Healthy",
    "int.status.syncing": "Syncing",
    "int.status.error": "Needs attention",
    "int.status.awaitingSource": "Awaiting Source",
    "int.status.catalogueOnly": "Catalogue only",

    "int.empty.title": "No source matches those filters",
    "int.empty.body": "Clear the search or widen the category to see the full catalogue.",
    "int.empty.clear": "Clear filters",
    "int.noClient": "Select a client workspace to see which sources are connected for it.",

    /* ══════════════════════════════════════════════════════════════════
       SETUP PANEL
       ══════════════════════════════════════════════════════════════════ */
    "int.detail.noneTitle": "Choose a source",
    "int.detail.noneBody":
      "Each source shows the exact read-only grant it needs, a configuration template and a live connection state. Nothing here can write to your environment.",
    "int.detail.value": "What it evidences",
    "int.detail.permissions": "Read-only grant required",
    "int.detail.config": "Configuration template",
    "int.detail.env": "Or configure with",
    "int.detail.copy": "Copy",
    "int.detail.copied": "Copied",
    "int.detail.checkCount": "{count} checks activate on connect",
    "int.detail.checkCountOne": "1 check activates on connect",

    "int.form.credential": "Credential",
    "int.form.credentialPlaceholder": "Paste the token, key or JSON secret",
    "int.form.credentialHint":
      "Encrypted with Fernet before it is stored. Never returned by any endpoint, never written to a log.",
    "int.form.config": "Configuration (non-secret JSON)",
    "int.form.configHint": "Everything here is stored in clear text. Keep only identifiers in it.",
    "int.form.connect": "Connect {provider}",
    "int.form.connecting": "Connecting…",
    "int.form.reconnect": "Replace credential",
    "int.form.noClient": "Select a client workspace first",
    "int.form.secretRequired": "Enter the credential to continue.",
    "int.form.configInvalid": "Configuration must be valid JSON.",
    "int.form.noCredential":
      "This source needs no credential. Verify a domain you own, then explicitly connect it to this workspace.",
    "int.perimeter.connectTitle": "Connect a verified domain",
    "int.perimeter.connectLead": "Prove control with a DNS TXT record or HTTP file. Verification and connection are separate steps; only a current proof can be selected for perimeter monitoring.",
    "int.perimeter.hostname": "Public domain",
    "int.perimeter.hostnamePlaceholder": "example.ma",
    "int.perimeter.method": "Ownership proof",
    "int.perimeter.methodDns": "DNS TXT record",
    "int.perimeter.methodHttp": "HTTP verification file",
    "int.perimeter.requestProof": "Start verification",
    "int.perimeter.adding": "Preparing proof…",
    "int.perimeter.publish": "Publish the following proof, then verify it",
    "int.perimeter.recordName": "TXT record name",
    "int.perimeter.recordValue": "TXT record value",
    "int.perimeter.fileUrl": "Verification file URL",
    "int.perimeter.verify": "Verify ownership",
    "int.perimeter.verifying": "Checking ownership…",
    "int.perimeter.available": "Verified domains available to connect",
    "int.perimeter.noAssets": "No current verified domains. Add a domain above, publish its proof, and verify ownership before connecting it.",
    "int.perimeter.current": "Active perimeter domain",
    "int.perimeter.connected": "Connected",
    "int.perimeter.verified": "Verified",
    "int.perimeter.expired": "Expired — verify ownership again",
    "int.perimeter.connectButton": "Connect to perimeter",
    "int.perimeter.connecting": "Connecting…",
    "int.perimeter.verifiedUntil": "Ownership verified through {date}",
    "int.perimeter.verifiedNotice": "Ownership of {hostname} is verified. Select Connect to perimeter to enable its checks.",
    "int.perimeter.connectedNotice": "{domain} is now connected to perimeter monitoring for this workspace.",
    "int.perimeter.quickConnectTitle": "Verified domain ready to connect",
    "int.perimeter.quickConnectBody": "Ownership has been verified. Connect the domain to start DNS, TLS and HTTP posture checks.",
    "int.error.perimeter": "The domain could not be connected. Refresh and verify that the ownership proof is current.",
    "int.form.catalogueOnly":
      "This source has a check catalogue but no connector in this build, so it cannot be connected yet. Its checks stay Awaiting Source.",

    /* ══════════════════════════════════════════════════════════════════
       CONNECTED + RUN
       ══════════════════════════════════════════════════════════════════ */
    "int.connected.title": "Connected sources",
    "int.connected.empty": "No source is connected for this client yet.",
    "int.connected.lastUsed": "Last used {when}",
    "int.connected.lastAttempted": "Last attempt {when}",
    "int.connected.lastSuccess": "Last successful collection {when}",
    "int.connected.lastError": "Last error {when}",
    "int.connected.neverUsed": "Never used in a run",
    "int.connected.remove": "Disconnect",
    "int.connected.removing": "Disconnecting…",
    "int.connected.removeAria": "Disconnect {provider}",

    "int.run.title": "Posture cycle",
    "int.run.body":
      "Runs every connected source against this client, records a tamper-evident evidence ledger and recalculates readiness.",
    "int.run.cta": "Run posture cycle",
    "int.run.running": "Running…",
    "int.run.resultTitle": "Cycle complete",
    "int.run.resultDetail":
      "{pass} passing · {fail} failing · {other} not applicable · score {score}%",
    "int.run.fingerprint": "Ledger fingerprint",
    "int.run.noSources":
      "Nothing is connected yet, so a cycle would resolve every check as not applicable. Connect a source or add a public domain first.",
    "int.run.viewMonitors": "Open monitors",

    /* ══════════════════════════════════════════════════════════════════
       NOTICES
       ══════════════════════════════════════════════════════════════════ */
    "int.note.title": "Read-only by construction",
    "int.note.body":
      "Every collector authenticates with a read-scoped credential and issues only describe/get/list calls. A write scope is never requested, and an over-granted credential cannot be used to modify your environment.",
    "int.perimeter.title": "Start with the perimeter",
    "int.perimeter.body":
      "Perimeter and DNS checks need no credential at all: a public domain produces SPF, DMARC, DKIM, TLS and security-header findings in seconds.",

    "int.success.connected": "{provider} connected. Its checks will report on the next posture cycle.",
    "int.success.removed": "{provider} disconnected. Its checks revert to Awaiting Source.",
    "int.error.load": "The integration catalogue could not be loaded.",
    "int.error.connect": "The credential could not be saved.",
    "int.error.remove": "The connection could not be removed.",
    "int.error.run": "The posture cycle failed.",

    /* ══════════════════════════════════════════════════════════════════
       PER-PROVIDER COPY
       ══════════════════════════════════════════════════════════════════ */
    "int.p.aws.name": "Amazon Web Services",
    "int.p.aws.value":
      "Evidences the AWS technical controls an ISO 27001 or SOC 2 audit asks about — encryption at rest, logging, network exposure and IAM hygiene — from the account itself rather than a screenshot.",
    "int.p.aws.permissions":
      "The AWS-managed `ReadOnlyAccess` policy, or least privilege: a cross-account role granting only ec2:Describe*, s3:GetBucket*, cloudtrail:DescribeTrails, iam:List*, iam:GetAccountSummary, rds:DescribeDBInstances and kms:DescribeKey.",

    "int.p.gcp.name": "Google Cloud Platform",
    "int.p.gcp.value":
      "CIS-aligned GCP posture: primitive owner/editor holders, user-managed service-account keys, public bucket access, VPC firewall exposure and audit log sinks.",
    "int.p.gcp.permissions":
      "A service account with `roles/viewer` plus `roles/iam.securityReviewer` at project scope. The collector authenticates with the cloud-platform.read-only OAuth scope, so it cannot write even if over-granted.",

    "int.p.azure.name": "Microsoft Azure",
    "int.p.azure.value":
      "Subscription-level Azure controls: storage encryption, network security group exposure, diagnostic settings, activity-log retention and Defender for Cloud posture.",
    "int.p.azure.permissions":
      "The built-in `Reader` role at subscription scope, plus `Security Reader` for Defender posture. Both are read-only and built in; anything unreadable degrades to an explicit unknown rather than a guess.",

    "int.p.google_workspace.name": "Google Workspace",
    "int.p.google_workspace.value":
      "Directory posture for Workspace: 2-step verification enrolment, super-admin count, password policy strength and external-sharing defaults.",
    "int.p.google_workspace.permissions":
      "A service account with domain-wide delegation authorised for admin.directory.user.readonly, admin.directory.group.readonly and admin.reports.audit.readonly. Read-only; nothing is modified.",

    "int.p.entra.name": "Microsoft Entra ID",
    "int.p.entra.value":
      "The identity questions auditors actually ask: is MFA enforced for admins, is legacy authentication blocked, how many guest and dormant accounts exist, are Conditional Access policies live.",
    "int.p.entra.permissions":
      "Graph application permissions `Directory.Read.All`, `Policy.Read.All` and `Application.Read.All`, with admin consent. Never grant Directory.ReadWrite.All — the collector does not write.",

    "int.p.okta.name": "Okta",
    "int.p.okta.value":
      "The same identity assurance for an Okta estate: MFA enrolment, admin-role breadth, dormant users, session lifetime and application assignment hygiene.",
    "int.p.okta.permissions":
      "A read-only API token with okta.users.read, okta.apps.read, okta.policies.read, okta.roles.read and okta.groups.read. A super-admin token also works but is over-privileged for a posture check.",

    "int.p.github.name": "GitHub",
    "int.p.github.value":
      "Source-control governance: branch protection on default branches, required reviews, secret scanning and organisation MFA enforcement.",
    "int.p.github.permissions":
      "A GitHub App installation with read-only permissions (administration, metadata, members), or a classic token scoped to read:org and repo. Write scopes are never required.",

    "int.p.cicd.name": "CI/CD Pipelines",
    "int.p.cicd.value":
      "Change-management evidence for ISO 27001 A.8.32 and SOC 2 CC8.1: is review required before merge, is the default branch protected, is force-push blocked, is secret scanning on.",
    "int.p.cicd.permissions":
      "A read-only GitHub App or token for Actions, or a GitLab access token with the `read_api` scope only. Read-only in both cases.",

    "int.p.cloudflare.name": "Cloudflare",
    "int.p.cloudflare.value":
      "Edge and perimeter posture: TLS mode and minimum version, HSTS, WAF enablement, bot-management coverage and whether origin IPs are exposed.",
    "int.p.cloudflare.permissions":
      "An API token scoped to one zone with Zone:Read, Zone Settings:Read, Zone WAF:Read and SSL and Certificates:Read. Scope to the single zone, not the whole account.",

    "int.p.kubernetes.name": "Kubernetes",
    "int.p.kubernetes.value":
      "Evaluates your manifests against cluster-hardening baselines — privileged containers, missing resource limits, hostPath mounts, root user, image provenance — before anything is deployed.",
    "int.p.kubernetes.permissions":
      "No credential required. Point the collector at a manifest path or rendered Helm output; the evaluator is static. For live reads, a ClusterRole with get/list on pods, deployments and namespaces is sufficient.",

    "int.p.mdm.name": "Mobile Device Management",
    "int.p.mdm.value":
      "Endpoint assurance: how many managed devices are encrypted, passcode-protected and actually compliant, versus enrolled-but-unmanaged.",
    "int.p.mdm.permissions":
      "Jamf: an API account with read-only privileges on computers and mobile devices. Kandji: an API token with read scope. Intune: the Entra Graph permissions plus DeviceManagementManagedDevices.Read.All.",

    "int.p.database.name": "Databases",
    "int.p.database.value":
      "Data-store posture: encryption at rest and in transit, authentication mode, public network exposure and the three backup states auditors ask about.",
    "int.p.database.permissions":
      "A read-only monitoring account. PostgreSQL: CONNECT plus pg_read_all_settings. MySQL: SELECT on performance_schema and information_schema. Never supply a user with DDL or write grants.",

    "int.p.perimeter.name": "Internet Perimeter",
    "int.p.perimeter.value":
      "External exposure review and DNS hygiene for a domain you nominate: SPF, DMARC, DKIM, CAA, dangling records, certificate-transparency exposure and HTTP security headers.",
    "int.p.perimeter.permissions":
      "No credential required. Public DNS and certificate-transparency lookups only, against the domain you nominate. This is the one source that works with zero setup.",
    "int.p.ticketing.name": "Ticketing (Jira / Linear)",
    "int.p.ticketing.value":
      "Security-issue SLA compliance, change-approval tickets tied to production releases, and incident post-mortem capture, read from your issue tracker.",
    "int.p.ticketing.permissions":
      "Read-only. Jira Cloud: an API token for a dedicated account with Browse Projects on the audited projects. Linear: a personal API key with read access to the team. No write scope is required.",
    "int.p.hris.name": "HRIS (BambooHR / Rippling)",
    "int.p.hris.value":
      "Onboarding background-check completion, security-training completion, and offboarding access revocation within 24 hours of the end date, read from your HR system.",
    "int.p.hris.permissions":
      "Read-only. BambooHR: an API key with read access to the employee directory. Rippling: a read-only API token. The collector never writes a record.",
  },

  fr: {
    /* ══════════════════════════════════════════════════════════════════
       EN-TÊTE DE PAGE
       ══════════════════════════════════════════════════════════════════ */
    "int.eyebrow": "Programme · Sources de données",
    "int.title": "Intégrations",
    "int.lead":
      "Chaque contrôle automatisé de cet espace de travail est prouvé par une connexion en lecture seule à un système que vous exploitez déjà. Connectez une source et ses contrôles rapportent une posture réelle ; laissez-la déconnectée et ses contrôles restent En attente de source — jamais conformes.",
    "int.system.title": "Services de la plateforme",
    "int.system.lead": "La configuration est vérifiée côté serveur. Les identifiants absents restent non configurés, jamais connectés.",
    "int.system.testEmail": "Envoyer un e-mail test",
    "int.system.testmailTest": "Tester la boîte Testmail",
    "int.system.configured": "Configuré",
    "int.system.partial": "Partiel",
    "int.system.missing": "Non configuré",
    "int.system.loading": "Chargement de l’état des services…",
    "int.system.testing": "Envoi…",
    "int.system.testSent": "Message test accepté par SMTP",
    "int.system.unavailable": "Configuration du service indisponible",

    "int.kpi.providers": "Sources câblées",
    "int.kpi.providersHint": "Réparties sur {categories} catégories",
    "int.kpi.checks": "Contrôles automatisés",
    "int.kpi.checksHint": "Dérivés du catalogue de contrôles, jamais d'une liste statique",
    "int.kpi.connected": "Connectées",
    "int.kpi.connectedHint": "{count} en attente de source",
    "int.kpi.connectedAll": "Toutes les sources sont connectées",
    "int.kpi.credentialless": "Sans identifiant",
    "int.kpi.credentiallessHint": "Les contrôles de domaine public tournent sans configuration",

    "int.filter.all": "Toutes les sources",
    "int.connectionFilter.label": "Filtrer les intégrations par état de connexion",
    "int.connectionFilter.all": "Toutes · {count}",
    "int.connectionFilter.connected": "Connectées · {count}",
    "int.connectionFilter.attention": "À vérifier · {count}",
    "int.connectionFilter.available": "Disponibles · {count}",
    "int.cat.cloud": "Cloud",
    "int.cat.identity": "Identité",
    "int.cat.code": "Code source",
    "int.cat.kubernetes": "Kubernetes",
    "int.cat.mdm": "Postes de travail",
    "int.cat.database": "Bases de données",
    "int.cat.network": "Réseau et périphérie",
    "int.cat.cicd": "CI/CD",
    "int.search.label": "Trouver une source",
    "int.search.placeholder": "Rechercher par nom, catégorie ou fournisseur…",
    "int.search.aria": "Rechercher une intégration",

    "int.list.title": "Catalogue des sources",
    "int.list.subtitle": "{shown} sources sur {total} · {checks} contrôles",
    "int.card.checks": "{count} contrôles",
    "int.card.checksOne": "1 contrôle",
    "int.card.select": "Afficher la configuration de {provider}",
    "int.card.selected": "Sélectionnée",

    "int.status.connected": "Connectée",
    "int.status.healthy": "Opérationnelle",
    "int.status.syncing": "Synchronisation",
    "int.status.error": "À vérifier",
    "int.status.awaitingSource": "En attente de source",
    "int.status.catalogueOnly": "Catalogue seul",

    "int.empty.title": "Aucune source ne correspond à ces filtres",
    "int.empty.body": "Effacez la recherche ou élargissez la catégorie pour afficher tout le catalogue.",
    "int.empty.clear": "Réinitialiser les filtres",
    "int.noClient": "Sélectionnez un espace client pour voir quelles sources lui sont connectées.",

    "int.detail.noneTitle": "Choisissez une source",
    "int.detail.noneBody":
      "Chaque source affiche l'accès en lecture seule exact qu'elle exige, un modèle de configuration et son état de connexion réel. Rien ici ne peut écrire dans votre environnement.",
    "int.detail.value": "Ce que la source prouve",
    "int.detail.permissions": "Accès en lecture seule requis",
    "int.detail.config": "Modèle de configuration",
    "int.detail.env": "Ou configurer via",
    "int.detail.copy": "Copier",
    "int.detail.copied": "Copié",
    "int.detail.checkCount": "{count} contrôles activés à la connexion",
    "int.detail.checkCountOne": "1 contrôle activé à la connexion",

    "int.form.credential": "Identifiant",
    "int.form.credentialPlaceholder": "Collez le jeton, la clé ou le secret JSON",
    "int.form.credentialHint":
      "Chiffré avec Fernet avant stockage. Jamais renvoyé par une API, jamais écrit dans un journal.",
    "int.form.config": "Configuration (JSON non secret)",
    "int.form.configHint": "Tout ce qui figure ici est stocké en clair. N'y mettez que des identifiants techniques.",
    "int.form.connect": "Connecter {provider}",
    "int.form.connecting": "Connexion…",
    "int.form.reconnect": "Remplacer l'identifiant",
    "int.form.noClient": "Sélectionnez d'abord un espace client",
    "int.form.secretRequired": "Saisissez l'identifiant pour continuer.",
    "int.form.configInvalid": "La configuration doit être un JSON valide.",
    "int.form.noCredential":
      "Cette source ne demande aucun identifiant. Vérifiez un domaine que vous possédez, puis connectez-le explicitement à cet espace client.",
    "int.perimeter.connectTitle": "Connecter un domaine vérifié",
    "int.perimeter.connectLead": "Prouvez le contrôle du domaine avec un enregistrement DNS TXT ou un fichier HTTP. La vérification et la connexion sont deux étapes distinctes ; seule une preuve valide peut être utilisée.",
    "int.perimeter.hostname": "Domaine public",
    "int.perimeter.hostnamePlaceholder": "example.ma",
    "int.perimeter.method": "Preuve de propriété",
    "int.perimeter.methodDns": "Enregistrement DNS TXT",
    "int.perimeter.methodHttp": "Fichier de vérification HTTP",
    "int.perimeter.requestProof": "Démarrer la vérification",
    "int.perimeter.adding": "Préparation de la preuve…",
    "int.perimeter.publish": "Publiez cette preuve, puis vérifiez-la",
    "int.perimeter.recordName": "Nom de l'enregistrement TXT",
    "int.perimeter.recordValue": "Valeur de l'enregistrement TXT",
    "int.perimeter.fileUrl": "URL du fichier de vérification",
    "int.perimeter.verify": "Vérifier la propriété",
    "int.perimeter.verifying": "Vérification en cours…",
    "int.perimeter.available": "Domaines vérifiés disponibles",
    "int.perimeter.noAssets": "Aucun domaine vérifié et encore valide. Ajoutez un domaine, publiez sa preuve et vérifiez-le avant de le connecter.",
    "int.perimeter.current": "Domaine de périmètre actif",
    "int.perimeter.connected": "Connecté",
    "int.perimeter.verified": "Vérifié",
    "int.perimeter.expired": "Expiré — vérifiez à nouveau la propriété",
    "int.perimeter.connectButton": "Connecter au périmètre",
    "int.perimeter.connecting": "Connexion…",
    "int.perimeter.verifiedUntil": "Propriété vérifiée jusqu'au {date}",
    "int.perimeter.verifiedNotice": "La propriété de {hostname} est vérifiée. Choisissez Connecter au périmètre pour activer les contrôles.",
    "int.perimeter.connectedNotice": "{domain} est maintenant connecté à la surveillance du périmètre de cet espace client.",
    "int.perimeter.quickConnectTitle": "Domaine vérifié prêt à connecter",
    "int.perimeter.quickConnectBody": "La propriété du domaine est vérifiée. Connectez-le pour démarrer les contrôles DNS, TLS et HTTP.",
    "int.error.perimeter": "Le domaine n'a pas pu être connecté. Actualisez la page et vérifiez que la preuve est toujours valide.",
    "int.form.catalogueOnly":
      "Cette source possède un catalogue de contrôles mais aucun connecteur dans cette version : elle ne peut pas encore être connectée. Ses contrôles restent En attente de source.",

    "int.connected.title": "Sources connectées",
    "int.connected.empty": "Aucune source n'est encore connectée pour ce client.",
    "int.connected.lastUsed": "Dernière utilisation : {when}",
    "int.connected.lastAttempted": "Dernière tentative : {when}",
    "int.connected.lastSuccess": "Dernière collecte réussie : {when}",
    "int.connected.lastError": "Dernière erreur : {when}",
    "int.connected.neverUsed": "Jamais utilisée dans un cycle",
    "int.connected.remove": "Déconnecter",
    "int.connected.removing": "Déconnexion…",
    "int.connected.removeAria": "Déconnecter {provider}",

    "int.run.title": "Cycle de posture",
    "int.run.body":
      "Exécute chaque source connectée pour ce client, enregistre un registre de preuves inviolable et recalcule la préparation.",
    "int.run.cta": "Lancer un cycle de posture",
    "int.run.running": "Exécution…",
    "int.run.resultTitle": "Cycle terminé",
    "int.run.resultDetail":
      "{pass} conformes · {fail} en échec · {other} non applicables · score {score} %",
    "int.run.fingerprint": "Empreinte du registre",
    "int.run.noSources":
      "Aucune source n'est connectée : un cycle résoudrait chaque contrôle comme non applicable. Connectez une source ou ajoutez un domaine public.",
    "int.run.viewMonitors": "Ouvrir les moniteurs",

    "int.note.title": "Lecture seule par conception",
    "int.note.body":
      "Chaque collecteur s'authentifie avec un identifiant en lecture et n'émet que des appels describe/get/list. Aucun accès en écriture n'est demandé, et un identifiant sur-privilégié ne peut pas modifier votre environnement.",
    "int.perimeter.title": "Commencez par le périmètre",
    "int.perimeter.body":
      "Les contrôles de périmètre et de DNS ne demandent aucun identifiant : un domaine public produit en quelques secondes des constats SPF, DMARC, DKIM, TLS et en-têtes de sécurité.",

    "int.success.connected": "{provider} est connectée. Ses contrôles rapporteront au prochain cycle de posture.",
    "int.success.removed": "{provider} est déconnectée. Ses contrôles repassent En attente de source.",
    "int.error.load": "Le catalogue d'intégrations n'a pas pu être chargé.",
    "int.error.connect": "L'identifiant n'a pas pu être enregistré.",
    "int.error.remove": "La connexion n'a pas pu être supprimée.",
    "int.error.run": "Le cycle de posture a échoué.",

    "int.p.aws.name": "Amazon Web Services",
    "int.p.aws.value":
      "Prouve les contrôles techniques AWS qu'un audit ISO 27001 ou SOC 2 exige — chiffrement au repos, journalisation, exposition réseau et hygiène IAM — depuis le compte lui-même, et non depuis une capture d'écran.",
    "int.p.aws.permissions":
      "La politique gérée `ReadOnlyAccess`, ou le moindre privilège : un rôle inter-comptes n'autorisant que ec2:Describe*, s3:GetBucket*, cloudtrail:DescribeTrails, iam:List*, iam:GetAccountSummary, rds:DescribeDBInstances et kms:DescribeKey.",

    "int.p.gcp.name": "Google Cloud Platform",
    "int.p.gcp.value":
      "Posture GCP alignée CIS : détenteurs de rôles primitifs owner/editor, clés de compte de service gérées par l'utilisateur, accès public aux buckets, exposition des pare-feux VPC et récepteurs de journaux d'audit.",
    "int.p.gcp.permissions":
      "Un compte de service avec `roles/viewer` et `roles/iam.securityReviewer` au niveau du projet. Le collecteur s'authentifie avec la portée OAuth cloud-platform.read-only : il ne peut pas écrire même sur-privilégié.",

    "int.p.azure.name": "Microsoft Azure",
    "int.p.azure.value":
      "Contrôles Azure au niveau de l'abonnement : chiffrement du stockage, exposition des groupes de sécurité réseau, paramètres de diagnostic, rétention du journal d'activité et posture Defender for Cloud.",
    "int.p.azure.permissions":
      "Le rôle intégré `Reader` au niveau de l'abonnement, plus `Security Reader` pour la posture Defender. Les deux sont en lecture seule ; tout élément illisible devient un inconnu explicite plutôt qu'une supposition.",

    "int.p.google_workspace.name": "Google Workspace",
    "int.p.google_workspace.value":
      "Posture de l'annuaire Workspace : adoption de la validation en deux étapes, nombre de super-administrateurs, robustesse de la politique de mot de passe et partage externe par défaut.",
    "int.p.google_workspace.permissions":
      "Un compte de service avec délégation à l'échelle du domaine, autorisé pour admin.directory.user.readonly, admin.directory.group.readonly et admin.reports.audit.readonly. Lecture seule ; rien n'est modifié.",

    "int.p.entra.name": "Microsoft Entra ID",
    "int.p.entra.value":
      "Les questions d'identité que les auditeurs posent réellement : le MFA est-il imposé aux administrateurs, l'authentification héritée est-elle bloquée, combien de comptes invités et dormants existent, les politiques d'accès conditionnel sont-elles actives.",
    "int.p.entra.permissions":
      "Les permissions applicatives Graph `Directory.Read.All`, `Policy.Read.All` et `Application.Read.All`, avec consentement administrateur. N'accordez jamais Directory.ReadWrite.All : le collecteur n'écrit pas.",

    "int.p.okta.name": "Okta",
    "int.p.okta.value":
      "La même assurance d'identité pour un parc Okta : adoption du MFA, étendue des rôles administrateur, comptes dormants, durée de session et hygiène d'affectation des applications.",
    "int.p.okta.permissions":
      "Un jeton d'API en lecture seule avec okta.users.read, okta.apps.read, okta.policies.read, okta.roles.read et okta.groups.read. Un jeton super-administrateur fonctionne aussi mais est sur-privilégié pour un contrôle de posture.",

    "int.p.github.name": "GitHub",
    "int.p.github.value":
      "Gouvernance du code source : protection des branches par défaut, revues obligatoires, analyse des secrets et imposition du MFA sur l'organisation.",
    "int.p.github.permissions":
      "Une installation GitHub App avec des permissions en lecture seule (administration, metadata, members), ou un jeton classique limité à read:org et repo. Aucune portée d'écriture n'est requise.",

    "int.p.cicd.name": "Pipelines CI/CD",
    "int.p.cicd.value":
      "Preuves de gestion du changement pour ISO 27001 A.8.32 et SOC 2 CC8.1 : la revue est-elle obligatoire avant fusion, la branche par défaut est-elle protégée, le force-push est-il bloqué, l'analyse des secrets est-elle active.",
    "int.p.cicd.permissions":
      "Une GitHub App ou un jeton en lecture seule pour Actions, ou un jeton d'accès GitLab limité à la portée `read_api`. Lecture seule dans les deux cas.",

    "int.p.cloudflare.name": "Cloudflare",
    "int.p.cloudflare.value":
      "Posture de périphérie : mode et version minimale TLS, HSTS, activation du WAF, couverture de la gestion des bots et exposition des adresses IP d'origine.",
    "int.p.cloudflare.permissions":
      "Un jeton d'API limité à une zone avec Zone:Read, Zone Settings:Read, Zone WAF:Read et SSL and Certificates:Read. Limitez-le à la zone concernée, pas au compte entier.",

    "int.p.kubernetes.name": "Kubernetes",
    "int.p.kubernetes.value":
      "Évalue vos manifestes contre les référentiels de durcissement — conteneurs privilégiés, limites de ressources absentes, montages hostPath, utilisateur root, provenance des images — avant tout déploiement.",
    "int.p.kubernetes.permissions":
      "Aucun identifiant requis. Pointez le collecteur vers un répertoire de manifestes ou une sortie Helm rendue ; l'évaluation est statique. Pour une lecture en direct, un ClusterRole avec get/list sur pods, deployments et namespaces suffit.",

    "int.p.mdm.name": "Gestion des postes mobiles",
    "int.p.mdm.value":
      "Assurance des postes de travail : combien d'appareils gérés sont chiffrés, protégés par code et réellement conformes, par opposition aux appareils inscrits mais non gérés.",
    "int.p.mdm.permissions":
      "Jamf : un compte API en lecture seule sur les ordinateurs et appareils mobiles. Kandji : un jeton d'API en lecture. Intune : les permissions Graph d'Entra plus DeviceManagementManagedDevices.Read.All.",

    "int.p.database.name": "Bases de données",
    "int.p.database.value":
      "Posture des données : chiffrement au repos et en transit, mode d'authentification, exposition réseau publique et les trois états de sauvegarde que les auditeurs demandent.",
    "int.p.database.permissions":
      "Un compte de supervision en lecture seule. PostgreSQL : CONNECT et pg_read_all_settings. MySQL : SELECT sur performance_schema et information_schema. Ne fournissez jamais un utilisateur avec des droits DDL ou d'écriture.",

    "int.p.perimeter.name": "Périmètre Internet",
    "int.p.perimeter.value":
      "Revue de l’exposition externe et hygiène DNS d'un domaine que vous désignez : SPF, DMARC, DKIM, CAA, enregistrements orphelins, exposition via la transparence des certificats et en-têtes de sécurité HTTP.",
    "int.p.perimeter.permissions":
      "Aucun identifiant requis. Uniquement des requêtes DNS publiques et de transparence des certificats, sur le domaine que vous désignez. C'est la seule source qui fonctionne sans aucune configuration.",
    "int.p.ticketing.name": "Ticketing (Jira / Linear)",
    "int.p.ticketing.value":
      "Respect des SLA des incidents de sécurité, tickets de validation de changement liés aux mises en production et post-mortems d'incident, lus depuis votre outil de tickets.",
    "int.p.ticketing.permissions":
      "Lecture seule. Jira Cloud : un jeton d'API pour un compte dédié avec le droit Parcourir les projets sur les projets auditeés. Linear : une clé d'API personnelle en lecture sur l'équipe. Aucun droit d'écriture n'est requis.",
    "int.p.hris.name": "SIRH (BambooHR / Rippling)",
    "int.p.hris.value":
      "Réalisation des vérifications d'antécédents à l'embauche, suivi de la formation à la sécurité et révocation des accès sous 24 heures après la date de sortie, lus depuis votre SIRH.",
    "int.p.hris.permissions":
      "Lecture seule. BambooHR : une clé d'API en lecture sur l'annuaire des employés. Rippling : un jeton d'API en lecture seule. Le collecteur n'écrit jamais d'enregistrement.",
  },
});
