import { defineMessages } from "./define";

/**
 * Copy for the Ka3kou3 workbench.
 *
 * The engine name is a PROPER NOUN and is never translated -- it is the product's name for
 * its own scanner, not a description. Everything around it is.
 */
export const ka3kou3 = defineMessages({
  en: {
    "k3.title": "Ka3kou3 Scanner",
    "k3.authorizationNote": "Before an active scan, verify ownership of the host and separately record the authorized testing scope. Both server-side gates apply.",
    "k3.assetsLink": "Verify assets",
    "k3.scopeLink": "Review scan authorization",
    "k3.subtitle":
      "Read-only detection across 102 built-in checks. Runs in-process: no external binary, no agent to install.",
    "k3.engineFirstParty": "First-party engine",
    "k3.templates": "templates",
    "k3.target": "Target",
    "k3.targetPlaceholder": "example.com or https://example.com/path",
    "k3.targetHint":
      "Only public hosts can be scanned. Loopback, private ranges and cloud metadata addresses are refused before any request.",
    "k3.severity": "Severity",
    "k3.allSeverities": "All severities",
    "k3.search": "Search checks…",
    "k3.run": "Run scan",
    "k3.running": "Scanning…",
    "k3.selectAll": "Select all",
    "k3.clear": "Clear",
    "k3.selected": "selected",
    "k3.findings": "Findings",
    "k3.noFindings": "No detections",
    "k3.noFindingsHint":
      "The scan completed and none of the selected checks matched. That is a real result, not an error.",
    "k3.notRun": "No scan yet",
    "k3.notRunHint":
      "Enter a target and run a scan. Results appear here with the evidence behind each detection.",
    "k3.promote": "Send to Risk Register",
    "k3.promoted": "In the risk register",
    "k3.promoteFailed": "Could not create the risk.",
    "k3.scanFailed": "The scan could not run.",
    "k3.templatesFailed": "Could not load the check catalogue.",
    "k3.needsWorkspace": "Select a workspace first.",
    "k3.needsTarget": "Enter a target to scan.",
    "k3.requests": "requests",
    "k3.checksRun": "checks run",
    "k3.duration": "duration",
    "k3.evidence": "Evidence",
    "k3.matchedAt": "Matched at",
    "k3.controls": "Controls",
    "k3.recentRuns": "Recent runs",
    "k3.noRuns": "No scans recorded for this workspace.",
    "k3.readOnly": "read-only",
  },
  fr: {
    "k3.title": "Scanner Ka3kou3",
    "k3.authorizationNote": "Avant un scan actif, vérifiez la propriété de l’hôte et consignez séparément le périmètre de test autorisé. Les deux contrôles côté serveur s’appliquent.",
    "k3.assetsLink": "Vérifier les actifs",
    "k3.scopeLink": "Vérifier l’autorisation de scan",
    "k3.subtitle":
      "Détection en lecture seule sur 102 contrôles intégrés. S'exécute dans le processus : aucun binaire externe, aucun agent à installer.",
    "k3.engineFirstParty": "Moteur propriétaire",
    "k3.templates": "modèles",
    "k3.target": "Cible",
    "k3.targetPlaceholder": "exemple.com ou https://exemple.com/chemin",
    "k3.targetHint":
      "Seuls les hôtes publics peuvent être scannés. Le loopback, les plages privées et les adresses de métadonnées cloud sont refusés avant toute requête.",
    "k3.severity": "Sévérité",
    "k3.allSeverities": "Toutes les sévérités",
    "k3.search": "Rechercher des contrôles…",
    "k3.run": "Lancer le scan",
    "k3.running": "Analyse en cours…",
    "k3.selectAll": "Tout sélectionner",
    "k3.clear": "Effacer",
    "k3.selected": "sélectionnés",
    "k3.findings": "Détections",
    "k3.noFindings": "Aucune détection",
    "k3.noFindingsHint":
      "Le scan est terminé et aucun contrôle sélectionné ne correspond. C'est un résultat réel, pas une erreur.",
    "k3.notRun": "Aucun scan",
    "k3.notRunHint":
      "Saisissez une cible et lancez un scan. Les résultats apparaissent ici avec les preuves de chaque détection.",
    "k3.promote": "Envoyer au registre des risques",
    "k3.promoted": "Dans le registre des risques",
    "k3.promoteFailed": "Impossible de créer le risque.",
    "k3.scanFailed": "Le scan n'a pas pu s'exécuter.",
    "k3.templatesFailed": "Impossible de charger le catalogue.",
    "k3.needsWorkspace": "Sélectionnez d'abord un espace de travail.",
    "k3.needsTarget": "Saisissez une cible à scanner.",
    "k3.requests": "requêtes",
    "k3.checksRun": "contrôles exécutés",
    "k3.duration": "durée",
    "k3.evidence": "Preuve",
    "k3.matchedAt": "Correspondance à",
    "k3.controls": "Contrôles",
    "k3.recentRuns": "Scans récents",
    "k3.noRuns": "Aucun scan enregistré pour cet espace de travail.",
    "k3.readOnly": "lecture seule",
  },
});
