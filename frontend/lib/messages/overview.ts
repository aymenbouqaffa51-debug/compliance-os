/**
 * Security overview (`/dashboard`).
 *
 * WHY ITS OWN MODULE
 * The dashboard copy is a complete surface: four KPI labels, six card titles, five
 * empty states, six failure states, and the status vocabulary for framework posture.
 * Appending that to `dashboard.ts` (which already serves the legacy readiness page)
 * would make two pages share one namespace and neither readable.
 *
 * THE HONESTY RULES IN THESE STRINGS
 *   * Every failure string names WHAT failed. "Could not load integration health" is
 *     actionable; "Something went wrong" is not.
 *   * Every empty state names the action that fills it, because an empty dashboard is
 *     a to-do list, not an error.
 *   * `ov.footnote` states plainly that the figures are computed from stored
 *     assessment data — so nobody reads the page as a certification.
 *   * The due-soon/overdue/expired ladder uses four distinct words. Collapsing them
 *     into "needs review" makes an already-broken commitment look like a calendar
 *     reminder.
 */

import { defineMessages } from "./define";

export const overview = defineMessages({
  en: {
    /* ---------------------------------------------------------- header */
    "dash.activeFrameworks": "Active frameworks",
    "dash.pillars": "Compliance programme",
    "dash.viewAll": "View all",
    "dash.controlsReady": "controls ready",
    "dash.noFrameworks": "No framework is being assessed yet",
    "dash.noFrameworksHint": "Add a framework to start tracking controls, evidence and readiness. Every figure on this page is computed from your own data.",
    "dash.browseFrameworks": "Browse frameworks",
    "dash.pillar.tests": "Automated tests",
    "dash.pillar.failing": "failing",
    "dash.pillar.passing": "passing",
    "dash.pillar.controls": "Controls",
    "dash.pillar.needsEvidence": "need work",
    "dash.pillar.ready": "ready",
    "dash.pillar.policies": "Policies",
    "dash.pillar.overdue": "overdue review",
    "dash.pillar.approved": "approved",
    "dash.pillar.people": "People",
    "dash.pillar.mfaGaps": "MFA gaps",
    "dash.pillar.active": "active",
    "dash.pillar.vendors": "Vendors",
    "dash.pillar.reviewOverdue": "review overdue",
    "dash.pillar.tracked": "tracked",
    "dash.pillar.evidence": "Evidence",
    "dash.pillar.needReview": "need review",
    "dash.pillar.fresh": "fresh",
    "dash.pillar.noData": "no data on record",
    "ov.title": "Security overview",
    "ov.subtitle": "Your compliance posture across frameworks, controls and evidence.",
    "ov.addIntegration": "Add integration",
    "ov.generateReport": "Generate report",
    "ov.retry": "Try again",
    "ov.loading": "Loading…",
    "ov.unknown": "Not assessed",
    "ov.failed": "Could not load",
    "ov.system": "System",

    /* ------------------------------------------------------- attention */
    "ov.attention": "{count} items need attention",
    "ov.reviewNow": "Review now",

    /* ------------------------------------------------------------ KPIs */
    "ov.kpis": "Key metrics",
    "ov.readiness": "Overall readiness",
    "ov.controlsPassing": "Controls passing",
    "ov.evidenceCollected": "Evidence collected",
    "ov.openRisks": "Open risks",
    "ov.assessedOf": "{assessed} of {total} controls assessed",
    "ov.notScored": "Not scored",
    "ov.frameworkNotScored": "No control has a committed assessment yet. Automated checks and human assessments are separate steps.",
    "ov.runChecks": "Run checks",
    "ov.assessControls": "Assess controls",
    "ov.gapsFoot": "{gaps} gaps · {partial} partial · {unassessed} unassessed",
    "ov.freshnessFoot": "{overdue} past their review date",
    "ov.highPriority": "{count} high priority",
    "ov.noneOpen": "None open",
    "ov.readinessFailed": "Could not load readiness. The figures above are unavailable, not zero.",

    /* --------------------------------------------------------- posture */
    "ov.postureByFramework": "Posture by framework",
    "ov.postureFailed": "Could not load the framework breakdown",
    "ov.noFrameworks": "No framework is being assessed yet",
    "ov.noFrameworksBody":
      "Readiness appears here once a framework applies to this workspace and controls have been assessed.",
    "ov.addFramework": "Choose a framework",
    "ov.onTrack": "On track",
    "ov.inProgress": "In progress",
    "ov.needsWork": "Needs work",
    "ov.viewAll": "View all",

    /* ----------------------------------------------------- integrations */
    "ov.integrationHealth": "Integration health",
    "ov.integrationsFailed": "Could not load integration health",
    "ov.noIntegrations": "No integration is connected",
    "ov.noIntegrationsBody":
      "Connect a cloud or identity provider and its checks start producing evidence automatically.",
    "ov.connected": "Connected",
    "ov.degraded": "Attention",
    "ov.syncError": "Last collection failed",

    /* --------------------------------------------------------- activity */
    "ov.recentActivity": "Recent activity",
    "ov.activityFailed": "Could not load the audit trail",
    "ov.noActivity": "No activity recorded yet",
    "ov.noActivityBody":
      "Every assessment, evidence upload and configuration change is recorded here with who made it and when.",

    /* --------------------------------------------------------- critical */
    "ov.criticalItems": "Critical items",
    "ov.criticalFailed": "Could not load overdue evidence and open risks",
    "ov.nothingCritical": "Nothing is overdue",
    "ov.nothingCriticalBody":
      "Overdue evidence and high-severity open risks appear here in date order.",
    "ov.due": "Due",

    /* --------------------------------------------------------- evidence */
    "ov.evidenceReview": "Evidence review status",
    "ov.freshnessFailed": "Could not load evidence freshness",
    "ov.noEvidence": "No evidence is on record",
    "ov.noEvidenceBody":
      "Evidence appears here when it is collected from an integration or recorded against a control.",
    "ov.addEvidence": "Record evidence",
    "ov.current": "Current",
    "ov.dueSoon": "Due soon",
    "ov.overdue": "Overdue",
    "ov.expired": "Expired",

    /* ---------------------------------------------------------- footer */
    "ov.footnote":
      "Every figure on this page is computed from assessment data stored for this workspace. Nothing is a sample, a target or a projection, and none of it is a certification.",
  },

  fr: {
    /* ---------------------------------------------------------- header */
    "dash.activeFrameworks": "Référentiels actifs",
    "dash.pillars": "Programme de conformité",
    "dash.viewAll": "Tout voir",
    "dash.controlsReady": "contrôles prêts",
    "dash.noFrameworks": "Aucun référentiel n'est encore évalué",
    "dash.noFrameworksHint": "Ajoutez un référentiel pour suivre les contrôles, les preuves et la préparation. Chaque chiffre de cette page est calculé à partir de vos propres données.",
    "dash.browseFrameworks": "Parcourir les référentiels",
    "dash.pillar.tests": "Tests automatisés",
    "dash.pillar.failing": "en échec",
    "dash.pillar.passing": "réussis",
    "dash.pillar.controls": "Contrôles",
    "dash.pillar.needsEvidence": "à traiter",
    "dash.pillar.ready": "prêts",
    "dash.pillar.policies": "Politiques",
    "dash.pillar.overdue": "revue en retard",
    "dash.pillar.approved": "approuvées",
    "dash.pillar.people": "Personnel",
    "dash.pillar.mfaGaps": "lacunes MFA",
    "dash.pillar.active": "actifs",
    "dash.pillar.vendors": "Fournisseurs",
    "dash.pillar.reviewOverdue": "revue en retard",
    "dash.pillar.tracked": "suivis",
    "dash.pillar.evidence": "Preuves",
    "dash.pillar.needReview": "à revoir",
    "dash.pillar.fresh": "à jour",
    "dash.pillar.noData": "aucune donnée enregistrée",
    "ov.title": "Vue d’ensemble de la sécurité",
    "ov.subtitle": "Votre posture de conformité par référentiel, par contrôle et par preuve.",
    "ov.addIntegration": "Ajouter une intégration",
    "ov.generateReport": "Générer un rapport",
    "ov.retry": "Réessayer",
    "ov.loading": "Chargement…",
    "ov.unknown": "Non évalué",
    "ov.failed": "Chargement impossible",
    "ov.system": "Système",

    /* ------------------------------------------------------- attention */
    "ov.attention": "{count} éléments demandent votre attention",
    "ov.reviewNow": "Examiner maintenant",

    /* ------------------------------------------------------------ KPIs */
    "ov.kpis": "Indicateurs clés",
    "ov.readiness": "Préparation globale",
    "ov.controlsPassing": "Contrôles conformes",
    "ov.evidenceCollected": "Preuves collectées",
    "ov.openRisks": "Risques ouverts",
    "ov.assessedOf": "{assessed} contrôles évalués sur {total}",
    "ov.notScored": "Non noté",
    "ov.frameworkNotScored": "Aucun contrôle ne possède encore d’évaluation enregistrée. Les contrôles automatisés et les évaluations humaines sont deux étapes distinctes.",
    "ov.runChecks": "Lancer les contrôles",
    "ov.assessControls": "Évaluer les contrôles",
    "ov.gapsFoot": "{gaps} écarts · {partial} partiels · {unassessed} non évalués",
    "ov.freshnessFoot": "{overdue} dépassent leur date de revue",
    "ov.highPriority": "{count} de priorité élevée",
    "ov.noneOpen": "Aucun ouvert",
    "ov.readinessFailed": "Impossible de charger la préparation. Les chiffres ci-dessus sont indisponibles, pas nuls.",

    /* --------------------------------------------------------- posture */
    "ov.postureByFramework": "Posture par référentiel",
    "ov.postureFailed": "Impossible de charger la répartition par référentiel",
    "ov.noFrameworks": "Aucun référentiel n’est encore évalué",
    "ov.noFrameworksBody":
      "La préparation apparaît ici dès qu’un référentiel s’applique à cet espace et que des contrôles ont été évalués.",
    "ov.addFramework": "Choisir un référentiel",
    "ov.onTrack": "Dans les temps",
    "ov.inProgress": "En cours",
    "ov.needsWork": "À traiter",
    "ov.viewAll": "Tout voir",

    /* ----------------------------------------------------- integrations */
    "ov.integrationHealth": "État des intégrations",
    "ov.integrationsFailed": "Impossible de charger l’état des intégrations",
    "ov.noIntegrations": "Aucune intégration n’est raccordée",
    "ov.noIntegrationsBody":
      "Raccordez un fournisseur cloud ou d’identité et ses contrôles produiront automatiquement des preuves.",
    "ov.connected": "Raccordé",
    "ov.degraded": "À surveiller",
    "ov.syncError": "La dernière collecte a échoué",

    /* --------------------------------------------------------- activity */
    "ov.recentActivity": "Activité récente",
    "ov.activityFailed": "Impossible de charger le journal d’audit",
    "ov.noActivity": "Aucune activité enregistrée",
    "ov.noActivityBody":
      "Chaque évaluation, dépôt de preuve et changement de configuration est consigné ici avec son auteur et son horodatage.",

    /* --------------------------------------------------------- critical */
    "ov.criticalItems": "Éléments critiques",
    "ov.criticalFailed": "Impossible de charger les preuves en retard et les risques ouverts",
    "ov.nothingCritical": "Rien n’est en retard",
    "ov.nothingCriticalBody":
      "Les preuves en retard et les risques ouverts de gravité élevée apparaissent ici par ordre de date.",
    "ov.due": "Échéance",

    /* --------------------------------------------------------- evidence */
    "ov.evidenceReview": "État de revue des preuves",
    "ov.freshnessFailed": "Impossible de charger la fraîcheur des preuves",
    "ov.noEvidence": "Aucune preuve enregistrée",
    "ov.noEvidenceBody":
      "Les preuves apparaissent ici lorsqu’elles sont collectées par une intégration ou enregistrées sur un contrôle.",
    "ov.addEvidence": "Enregistrer une preuve",
    "ov.current": "À jour",
    "ov.dueSoon": "Bientôt due",
    "ov.overdue": "En retard",
    "ov.expired": "Expirée",

    /* ---------------------------------------------------------- footer */
    "ov.footnote":
      "Chaque chiffre de cette page est calculé à partir des données d’évaluation enregistrées pour cet espace. Rien n’est un exemple, une cible ni une projection, et rien ici n’est une certification.",
  },
});
