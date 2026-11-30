"""Batch 4 — financial services, automotive, cloud vendor, and custom frameworks.

One design decision worth stating: **custom-frameworks** ships with zero
controls and `custom: true`. It is a container for a customer's imported control
set, which lives in their tenant data. Inventing preset "custom" controls would be
the one entry in this catalogue that is pure fiction, so the file declares the
capability and carries no controls. The test suite asserts that.

The prohibited-vocabulary guardrail from Law 05-20 art. 49 is respected
throughout: these files describe control requirements, never services we sell.
"""

from __future__ import annotations

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from _framework_authoring import control, emit, report  # noqa: E402

results: list[dict] = []

_FIN = dict(
    applicability="conditional",
    condition="sector == 'finance' or sector == 'fintech' or is_public_entity",
    guidance="Applicable aux entités financières et à leurs prestataires TIC. Inactif "
             "pour une organisation hors du secteur financier.",
)

# ══════════════════════════════════════════════════════════════════════════
# DORA — Digital Operational Resilience Act (EU) 2022/2554
# ══════════════════════════════════════════════════════════════════════════
results.append(emit(
    id="dora",
    name="DORA — Règlement (UE) 2022/2554",
    version="2022/2554",
    authority="Union européenne — autorités de supervision financière (ESAs)",
    source_url="",
    description=(
        "Exigences de résilience opérationnelle numérique pour les entités financières et "
        "leurs prestataires TIC, organisées en cinq piliers : gouvernance et risque TIC, "
        "gestion des incidents, tests de résilience, risque lié aux prestataires tiers, "
        "et partage d'information."
    ),
    disclaimer=(
        "Ce fichier reformule les exigences des cinq piliers pour l'évaluation et ne "
        "reproduit pas le texte du règlement. La qualification d'entité financière relève "
        "de l'autorité de supervision."
    ),
    extra={"granularity": "pillar-requirement", "category": "financial"},
    controls=[
        control("DORA-1", "Gouvernance et responsabilité de la résilience",
                "Pilier 1 — Gouvernance",
                "L'organe de direction porte la responsabilité de la résilience "
                "opérationnelle numérique, approuve la stratégie et les tolérances au risque, "
                "et reçoit un reporting régulier sur la posture TIC.",
                5.0,
                ["Stratégie de résilience approuvée par l'organe de direction",
                 "Tolérances au risque TIC définies",
                 "Comptes rendus de reporting au conseil"],
                maps_to=["A.5.1", "A.5.4"], **_FIN),
        control("DORA-2", "Cadre de gestion du risque TIC",
                "Pilier 1 — Risque TIC",
                "Un cadre de gestion du risque TIC documenté identifie, évalue et traite les "
                "risques liés aux systèmes, avec une cartographie des actifs et des fonctions "
                "métier critiques.",
                5.0,
                ["Cadre de gestion du risque TIC",
                 "Cartographie actifs et fonctions critiques",
                 "Registre des risques TIC avec traitements"],
                maps_to=["A.5.8", "A.8.9", "MA05-20-02"], **_FIN),
        control("DORA-3", "Protection et prévention",
                "Pilier 1 — Protection",
                "Les systèmes critiques sont protégés par des contrôles techniques "
                "proportionnés : accès, chiffrement, durcissement, segmentation et "
                "surveillance continue de l'intégrité.",
                4.5,
                ["Configuration durcie des systèmes critiques",
                 "Preuve de chiffrement",
                 "Schéma de segmentation réseau"],
                maps_to=["A.8.9", "A.8.24", "A.8.20", "MA05-20-12"], **_FIN),
        control("DORA-4", "Détection des anomalies et des incidents",
                "Pilier 1 — Détection",
                "Des mécanismes de détection continue identifient les anomalies et incidents "
                "TIC, avec des seuils d'alerte définis et une capacité de corrélation entre "
                "sources.",
                4.5,
                ["Configuration des alertes et seuils",
                 "Sources de journalisation corrélées",
                 "Preuve d'un incident détecté et traité"],
                maps_to=["A.8.16", "A.8.15", "MA05-20-06"], **_FIN),
        control("DORA-5", "Gestion des incidents TIC",
                "Pilier 2 — Incidents",
                "Les incidents TIC sont classifiés, traités et documentés selon une procédure "
                "définie, avec des délais de résolution par criticité et un retour "
                "d'expérience systématique.",
                5.0,
                ["Procédure de gestion des incidents avec classification",
                 "Registre des incidents avec délais",
                 "Post-mortems documentés"],
                maps_to=["A.5.24", "A.5.26", "A.5.27", "MA05-20-07"], **_FIN),
        control("DORA-6", "Notification des incidents majeurs",
                "Pilier 2 — Notification",
                "Un incident TIC majeur est notifié à l'autorité compétente selon un "
                "calendrier défini (alerte précoce, notification, rapport final), avec des "
                "critères de qualification documentés.",
                5.0,
                ["Critères de qualification d'incident majeur",
                 "Procédure de notification avec jalons",
                 "Registre des notifications effectuées"],
                maps_to=["A.5.5", "A.5.26", "MA05-20-07"], **_FIN),
        control("DORA-7", "Programme de tests de résilience",
                "Pilier 3 — Tests",
                "Un programme de tests de résilience numérique est établi et documenté, avec "
                "des scénarios couvrant les fonctions critiques et une revue des résultats "
                "par la direction.",
                4.5,
                ["Programme de tests pluriannuel",
                 "Rapports de test avec scénarios",
                 "Plan de remédiation issu des tests"],
                maps_to=["A.8.29", "A.8.8", "MA05-20-05"], **_FIN),
        control("DORA-8", "Tests avancés par équipes autorisées",
                "Pilier 3 — TLPT",
                "Les entités désignées réalisent des tests avancés par des équipes "
                "indépendantes autorisées, sur un périmètre signé, sans interruption "
                "injustifiée du service, avec un reporting et une remédiation vérifiée.",
                5.0,
                ["Périmètre et autorisation écrits",
                 "Rapport de test indépendant",
                 "Preuve de vérification de la remédiation"],
                maps_to=["A.8.29", "A.8.34", "MA05-20-05"], **_FIN),
        control("DORA-9", "Gestion du risque lié aux prestataires TIC",
                "Pilier 4 — Tiers",
                "Le risque lié aux prestataires TIC est géré de bout en bout : due diligence "
                "avant contractualisation, clauses obligatoires, registre d'information, "
                "surveillance des niveaux de service et stratégie de sortie.",
                5.0,
                ["Registre d'information des accords TIC",
                 "Clauses contractuelles obligatoires",
                 "Stratégie de sortie documentée"],
                maps_to=["A.5.19", "A.5.21", "A.5.22", "MA05-20-09"], **_FIN),
        control("DORA-10", "Concentration des prestataires et sortie",
                "Pilier 4 — Concentration",
                "Les risques de concentration sur un même prestataire sont évalués, et une "
                "stratégie de sortie réaliste est définie et testée pour chaque fonction "
                "critique externalisée.",
                4.5,
                ["Analyse de concentration des prestataires",
                 "Plan de sortie testé ou revu",
                 "Preuve de réversibilité évaluée"],
                maps_to=["A.5.22", "MA05-20-09", "MA05-20-10"], **_FIN),
        control("DORA-11", "Partage d'information sur les menaces",
                "Pilier 5 — Partage",
                "La participation à des dispositifs de partage d'information sur les menaces "
                "est encadrée, avec une protection de la confidentialité des informations "
                "échangées et une intégration dans la veille.",
                3.0,
                ["Politique de partage d'information",
                 "Preuve de participation à un dispositif",
                 "Protection de la confidentialité des échanges"],
                maps_to=["A.5.6", "A.5.7"], **_FIN),
        control("DORA-12", "Plan de continuité et de reprise TIC",
                "Pilier 1 — Continuité",
                "Un plan de continuité TIC est maintenu, testé au moins annuellement, avec "
                "des objectifs de reprise définis pour chaque fonction critique et une "
                "capacité de basculement prouvée.",
                5.0,
                ["Plan de continuité TIC",
                 "Preuve de test annuel",
                 "Objectifs RTO/RPO par fonction critique"],
                maps_to=["A.5.29", "A.5.30", "A.8.13", "MA05-20-08"], **_FIN),
    ],
))

# ══════════════════════════════════════════════════════════════════════════
# OFDSS — Open Finance Data Security Standard
# ══════════════════════════════════════════════════════════════════════════
results.append(emit(
    id="ofdss",
    name="OFDSS — Open Finance Data Security Standard",
    version="1.0",
    authority="Open Finance / secteur financier ouvert",
    source_url="",
    description=(
        "Exigences de sécurité pour les acteurs de la finance ouverte et les fournisseurs "
        "de services d'information sur les comptes, orientées cloud et API : gestion des "
        "consentements, protection des données de compte et sécurité des interfaces."
    ),
    disclaimer=(
        "Référentiel sectoriel. Ce fichier reformule les exigences pour la préparation ; "
        "l'exigence contractuelle du client ou de l'autorité prévaut."
    ),
    extra={"granularity": "control-area", "category": "financial"},
    controls=[
        control("OFDSS-01", "Consentement explicite et traçable",
                "Consentement",
                "Le consentement du client est recueilli de manière explicite, horodaté, "
                "portant sur des finalités et des durées définies, et il peut être retiré "
                "avec un effet immédiat sur l'accès aval.",
                5.0,
                ["Preuve de consentement horodaté",
                 "Procédure de retrait avec effet immédiat",
                 "Registre des consentements et retraits"],
                maps_to=["A.5.34", "MA09-08-08"], **_FIN),
        control("OFDSS-02", "Minimisation des données de compte",
                "Données",
                "Seules les données strictement nécessaires au service consenti sont "
                "collectées et conservées, avec une durée de conservation alignée sur la "
                "finalité et une suppression effective à l'échéance.",
                4.5,
                ["Cartographie données vers finalité",
                 "Durée de conservation par catégorie",
                 "Preuve de purge à l'échéance"],
                maps_to=["A.5.34", "A.8.10", "MA09-08-07"], **_FIN),
        control("OFDSS-03", "Sécurité des API d'accès aux comptes",
                "API",
                "Les interfaces d'accès aux données de compte sont authentifiées, autorisées "
                "par consentement, limitées en débit et protégées contre l'énumération et "
                "l'injection.",
                5.0,
                ["Spécification d'authentification des API",
                 "Politique de limitation de débit",
                 "Preuve de tests d'injection"],
                maps_to=["A.8.26", "A.8.5", "MA05-20-05"], **_FIN),
        control("OFDSS-04", "Chiffrement des données financières",
                "Cryptographie",
                "Les données de compte et les jetons sont chiffrés en transit et au repos, "
                "avec une gestion des clés conforme et une séparation des environnements.",
                5.0,
                ["Preuve de chiffrement en transit et au repos",
                 "Gestion des clés documentée",
                 "Séparation des environnements"],
                maps_to=["A.8.24", "A.8.31", "MA09-08-06"], **_FIN),
        control("OFDSS-05", "Journalisation des accès aux données financières",
                "Traçabilité",
                "Chaque accès à une donnée de compte est journalisé avec l'identité du "
                "demandeur, le consentement associé et le résultat, et les journaux sont "
                "protégés et conservés.",
                4.5,
                ["Configuration de journalisation des accès",
                 "Lien journal vers consentement",
                 "Durée de conservation"],
                maps_to=["A.8.15", "MA05-20-06"], **_FIN),
        control("OFDSS-06", "Gestion des secrets et des jetons",
                "Secrets",
                "Les secrets d'API, jetons d'accès et clés de signature sont stockés dans un "
                "coffre, jamais dans le code, avec rotation périodique et révocation "
                "immédiate en cas de compromission suspectée.",
                5.0,
                ["Inventaire des secrets et de leur emplacement",
                 "Procédure de rotation",
                 "Procédure de révocation d'urgence"],
                maps_to=["A.5.17", "A.8.24", "MA05-20-11"], **_FIN),
        control("OFDSS-07", "Sécurité de la chaîne de développement",
                "Développement",
                "Le code est revu, les dépendances sont inventoriées et analysées, et aucun "
                "déploiement ne contourne les contrôles de qualité et de sécurité.",
                4.0,
                ["Preuve de revue de code",
                 "Inventaire des dépendances avec analyse",
                 "Contrôles de déploiement documentés"],
                maps_to=["A.8.25", "A.8.28", "A.8.32", "MA05-20-05"], **_FIN),
        control("OFDSS-08", "Détection et réponse aux incidents",
                "Incidents",
                "Une capacité de détection et de réponse couvre les accès non autorisés aux "
                "données financières, avec notification au client et à l'autorité selon les "
                "délais applicables.",
                4.5,
                ["Plan de réponse aux incidents",
                 "Procédure de notification client et autorité",
                 "Registre des incidents"],
                maps_to=["A.5.26", "MA05-20-07"], **_FIN),
        control("OFDSS-09", "Réversibilité et sortie de relation",
                "Réversibilité",
                "En fin de relation, les données sont restituées au client ou à l'acteur "
                "concerné puis supprimées de manière prouvable, y compris dans les "
                "sauvegardes.",
                4.0,
                ["Plan de réversibilité documenté",
                 "Certificat de suppression",
                 "Couverture des sauvegardes"],
                maps_to=["A.8.10", "MA05-20-09", "MA09-08-07"], **_FIN),
    ],
))

# ══════════════════════════════════════════════════════════════════════════
# 23 NYCRR 500 — New York financial services
# ══════════════════════════════════════════════════════════════════════════
results.append(emit(
    id="23-nycrr-500",
    name="23 NYCRR 500 — New York Department of Financial Services",
    version="Part 500 (2023 amendment)",
    authority="New York State Department of Financial Services",
    source_url="",
    description=(
        "Exigences de cybersécurité pour les entités financières sous supervision de l'État "
        "de New York : programme de cybersécurité, politique de sécurité, contrôle d'accès, "
        "plan de réponse, notification, formation et surveillance des prestataires tiers."
    ),
    disclaimer=(
        "Ce fichier reformule les sections applicables pour la préparation et ne reproduit "
        "pas le texte réglementaire. La certification de conformité est déposée par un "
        "dirigeant auprès du régulateur."
    ),
    extra={"granularity": "section", "category": "financial"},
    controls=[
        control("NY500-02", "Programme de cybersécurité",
                "§ 500.2 — Programme",
                "Un programme de cybersécurité écrit est maintenu, approuvé par la direction, "
                "avec des politiques, des procédures, des contrôles et une revue annuelle de "
                "son efficacité.",
                4.5,
                ["Programme de cybersécurité approuvé",
                 "Preuve de revue annuelle",
                 "Comptes rendus de reporting au conseil"],
                maps_to=["A.5.1", "A.5.36"], **_FIN),
        control("NY500-03", "Politique de sécurité de l'information",
                "§ 500.3 — Politique",
                "Une politique de sécurité est approuvée et communiquée, elle définit les "
                "responsabilités et elle est revue au moins annuellement et après tout "
                "changement significatif.",
                4.0,
                ["Politique approuvée et datée",
                 "Preuve de diffusion au personnel",
                 "Historique des revues"],
                maps_to=["A.5.1", "A.5.37"], **_FIN),
        control("NY500-04", "Gestion du risque et classification des données",
                "§ 500.9, § 500.12 — Risque",
                "Le risque est évalué périodiquement et la classification des données est "
                "appliquée, avec des exigences de protection proportionnées à la sensibilité.",
                4.0,
                ["Rapport d'évaluation de risque",
                 "Schéma de classification appliqué",
                 "Contrôles proportionnés par catégorie"],
                maps_to=["A.5.8", "A.5.12", "MA05-20-02"], **_FIN),
        control("NY500-05", "Contrôle d'accès et authentification",
                "§ 500.7 — Accès",
                "L'accès est limité par des politiques écrites, avec MFA sur les accès "
                "externes et privilégiés, comptes nominatifs et revue périodique des "
                "habilitations.",
                4.5,
                ["Politique de contrôle d'accès",
                 "Configuration MFA",
                 "Preuve de revue des habilitations"],
                maps_to=["A.5.15", "A.8.2", "A.8.5", "MA05-20-11"], **_FIN),
        control("NY500-06", "Journalisation et détection",
                "§ 500.6 — Surveillance",
                "Les événements de sécurité sont journalisés, conservés trois ans (dont un an "
                "accessible), protégés, et détectés par des mécanismes de surveillance "
                "continus.",
                4.5,
                ["Politique de journalisation avec durée de conservation",
                 "Preuve de conservation 3 ans",
                 "Configuration de surveillance et d'alerte"],
                maps_to=["A.8.15", "A.8.16", "MA05-20-06"], **_FIN),
        control("NY500-08", "Plan de réponse aux incidents",
                "§ 500.16 — Réponse",
                "Un plan de réponse aux incidents écrit couvre les rôles, la communication, "
                "l'atténuation et le rétablissement, et il est exercé au moins annuellement.",
                4.5,
                ["Plan de réponse aux incidents",
                 "Preuve d'exercice annuel",
                 "Matrice d'escalade et contacts"],
                maps_to=["A.5.24", "A.5.26", "MA05-20-07"], **_FIN),
        control("NY500-17", "Notification d'événement de cybersécurité",
                "§ 500.17 — Notification",
                "Les violations et événements de cybersécurité notifiables sont signalés au "
                "superviseur dans les 72 heures, avec les informations requises et une "
                "coordination avec les autorités.",
                5.0,
                ["Procédure de notification dans les 72 heures",
                 "Modèle de notification",
                 "Registre des notifications déposées"],
                maps_to=["A.5.5", "MA05-20-07"], **_FIN),
        control("NY500-14", "Surveillance des prestataires tiers",
                "§ 500.11 — Tiers",
                "Une politique de sécurité des tiers est appliquée selon le risque, et la "
                "quarantaine n'est pas l'unique réponse : l'accès tiers est encadré, évalué et "
                "révoqué au terme de la relation.",
                4.0,
                ["Politique de sécurité des tiers",
                 "Évaluations de risque par prestataire",
                 "Preuve de révocation d'accès en fin de relation"],
                maps_to=["A.5.19", "A.5.22", "MA05-20-09"], **_FIN),
        control("NY500-18", "Formation de sensibilisation",
                "N/A — Bonne pratique",
                "Le personnel reçoit une formation de sensibilisation à la cybersécurité au "
                "moins annuellement, avec un suivi de réalisation et un contenu actualisé "
                "selon les menaces.",
                3.0,
                ["Programme de formation annuel",
                 "Taux de réalisation",
                 "Preuve d'actualisation du contenu"],
                maps_to=["A.6.3"], **_FIN),
    ],
))

# ══════════════════════════════════════════════════════════════════════════
# CPS 234 — APRA (Australia)
# ══════════════════════════════════════════════════════════════════════════
results.append(emit(
    id="cps-234",
    name="CPS 234 — Prudential Practice (Australie)",
    version="2019",
    authority="Australian Prudential Regulation Authority (APRA)",
    source_url="",
    description=(
        "Exigences de sécurité de l'information pour les entités régulées australiennes et "
        "leurs prestataires de services liés, structurées autour de la gouvernance, de la "
        "classification des actifs, de la mise en œuvre des contrôles et de la notification "
        "d'incidents."
    ),
    disclaimer=(
        "Ce fichier reformule les exigences prudentielles pour la préparation et ne "
        "reproduit pas le texte de la norme. L'appréciation de conformité relève de l'APRA."
    ),
    extra={"granularity": "requirement", "category": "financial"},
    controls=[
        control("CPS234-9", "Conformité et maintien des contrôles",
                "Paragraphe 9 — Conformité",
                "L'entité maintient une capacité de sécurité de l'information conforme aux "
                "exigences, revue périodiquement, avec des écarts tracés et corrigés dans des "
                "délais définis.",
                4.5,
                ["Programme de conformité documenté",
                 "Registre des écarts avec échéances",
                 "Preuve de clôture des écarts"],
                maps_to=["A.5.36"], **_FIN),
        control("CPS234-10", "Gouvernance de la sécurité de l'information",
                "Paragraphe 10 — Gouvernance",
                "Un cadre de gouvernance définit clairement les rôles de l'organe de "
                "direction, de la direction exécutive et des fonctions de contrôle, avec une "
                "obligation d'information régulière.",
                4.5,
                ["Cadre de gouvernance approuvé",
                 "Définition des rôles et responsabilités",
                 "Preuve de reporting régulier au conseil"],
                maps_to=["A.5.4", "A.5.1"], **_FIN),
        control("CPS234-13", "Politique de sécurité de l'information",
                "Paragraphe 13 — Politique",
                "Une politique de sécurité approuvée par l'organe de direction est appliquée, "
                "couvrant l'ensemble des actifs informationnels et revue périodiquement.",
                4.0,
                ["Politique approuvée par le conseil",
                 "Preuve d'application",
                 "Historique des revues"],
                maps_to=["A.5.1", "A.5.37"], **_FIN),
        control("CPS234-14", "Identification et classification des actifs",
                "Paragraphe 14 — Actifs",
                "Les actifs informationnels sont identifiés, classifiés par criticité et "
                "associés à un propriétaire, avec une revue périodique de la classification.",
                4.0,
                ["Inventaire des actifs avec propriétaire",
                 "Classification par criticité",
                 "Preuve de revue périodique"],
                maps_to=["A.5.9", "A.5.12", "MA05-20-03"], **_FIN),
        control("CPS234-15", "Mise en œuvre des contrôles",
                "Paragraphe 15 — Contrôles",
                "Les contrôles sont mis en œuvre et maintenus selon la criticité des actifs, "
                "avec une documentation qui permet de démontrer la conception et "
                "l'efficacité opérationnelle.",
                4.0,
                ["Documentation des contrôles par actif critique",
                 "Preuve d'efficacité opérationnelle",
                 "Lien actif vers contrôle"],
                maps_to=["A.5.36", "A.8.9"], **_FIN),
        control("CPS234-16", "Test des contrôles",
                "Paragraphe 16 — Tests",
                "L'efficacité des contrôles est testée périodiquement, par des tests "
                "internes ou des évaluations indépendantes, et les résultats déclenchent une "
                "remédiation documentée.",
                4.0,
                ["Programme de test des contrôles",
                 "Rapports de test",
                 "Plan de remédiation suivi"],
                maps_to=["A.8.29", "A.5.35"], **_FIN),
        control("CPS234-17", "Notification des incidents",
                "Paragraphe 17 — Incidents",
                "Les incidents de sécurité de l'information sont notifiés à l'APRA dans les "
                "72 heures lorsqu'ils sont significatifs, avec une évaluation documentée et "
                "un suivi de résolution.",
                5.0,
                ["Procédure de notification dans les 72 heures",
                 "Critères de significativité",
                 "Registre des notifications"],
                maps_to=["A.5.5", "A.5.26", "MA05-20-07"], **_FIN),
        control("CPS234-18", "Incidents impliquant des prestataires liés",
                "Paragraphe 18 — Tiers",
                "Les incidents affectant un prestataire de services lié sont détectés et "
                "notifiés selon les mêmes exigences, avec des obligations contractuelles de "
                "notification en cascade.",
                4.5,
                ["Clause contractuelle de notification",
                 "Registre des incidents tiers",
                 "Preuve de notification en cascade"],
                maps_to=["A.5.19", "A.5.22", "MA05-20-09"], **_FIN),
        control("CPS234-19", "Audit et assurance indépendante",
                "Paragraphe 19-20 — Audit",
                "Les contrôles liés aux actifs critiques font l'objet d'un audit ou d'une "
                "revue indépendante au moins tous les trois ans, avec communication des "
                "résultats à l'organe de direction.",
                4.0,
                ["Rapport d'audit indépendant",
                 "Preuve de communication au conseil",
                 "Plan de remédiation issu de l'audit"],
                maps_to=["A.5.35"], **_FIN),
    ],
))

# ══════════════════════════════════════════════════════════════════════════
# CRI Profile — Cyber Risk Institute
# ══════════════════════════════════════════════════════════════════════════
results.append(emit(
    id="cri-profile",
    name="CRI Profile — Financial Services Cyber Risk",
    version="2.0",
    authority="Cyber Risk Institute",
    source_url="",
    description=(
        "Profil de cyber-risque du secteur financier, organisé en quatre niveaux "
        "d'application croissante, aligné sur NIST CSF et les exigences prudentielles "
        "sectorielles. Conçu pour être déclaré par une entité financière à ses autorités."
    ),
    disclaimer=(
        "Référentiel sectoriel. Ce fichier reformule les domaines du profil pour la "
        "préparation ; le niveau d'application retenu relève de l'entité et de son "
        "régulateur."
    ),
    extra={
        "granularity": "domain",
        "category": "financial",
        "coverage_note": "Domaines du profil. Les quatre niveaux d'application (tiers) ne "
                        "sont pas individualisés ; chaque contrôle est évalué au niveau "
                        "retenu par l'entité.",
    },
    controls=[
        control("CRI-GOV", "Gouvernance et gestion du risque", "Governance",
                "La gouvernance du cyber-risque est définie avec des responsabilités "
                "explicites, une tolérance au risque approuvée et une intégration dans le "
                "dispositif global de gestion des risques de l'entreprise.",
                4.5,
                ["Tolérance au risque approuvée",
                 "Définition des responsabilités",
                 "Preuve d'intégration au registre des risques"],
                maps_to=["A.5.1", "A.5.4"], **_FIN),
        control("CRI-ID", "Identification des actifs et des dépendances",
                "Identification",
                "Les actifs critiques, les flux de données et les dépendances internes et "
                "externes sont identifiés et cartographiés, avec une mise à jour lors de tout "
                "changement significatif.",
                4.0,
                ["Cartographie des actifs critiques",
                 "Cartographie des dépendances tierces",
                 "Procédure de mise à jour"],
                maps_to=["A.5.9", "MA05-20-03"], **_FIN),
        control("CRI-PR", "Protection et contrôles préventifs", "Protection",
                "Les contrôles préventifs protègent les actifs critiques : accès, "
                "chiffrement, durcissement, séparation des environnements et gestion des "
                "vulnérabilités.",
                4.5,
                ["Configuration durcie de référence",
                 "Preuve de chiffrement",
                 "Délais de correction des vulnérabilités"],
                maps_to=["A.8.8", "A.8.9", "A.8.24", "MA05-20-02"], **_FIN),
        control("CRI-DET", "Détection et surveillance continue", "Detection",
                "Une capacité de détection continue identifie les activités anormales et les "
                "indicateurs de compromission, avec une corrélation entre sources et des "
                "seuils d'alerte revus.",
                4.5,
                ["Sources de détection corrélées",
                 "Seuils d'alerte définis",
                 "Preuve de revue des détections"],
                maps_to=["A.8.16", "A.8.15", "MA05-20-06"], **_FIN),
        control("CRI-RES", "Réponse et rétablissement", "Response & Recovery",
                "La réponse aux incidents et le rétablissement sont planifiés et exercés, "
                "avec des scénarios couvrant les actifs critiques et une communication de "
                "crise préparée.",
                4.5,
                ["Plan de réponse et de rétablissement",
                 "Preuve d'exercice par scénario",
                 "Plan de communication de crise"],
                maps_to=["A.5.29", "A.5.26", "MA05-20-08"], **_FIN),
        control("CRI-TPRM", "Gestion du risque des tiers", "Third-Party Risk",
                "Le risque des tiers est géré sur tout le cycle de vie : due diligence, "
                "clauses contractuelles, surveillance continue et plan de sortie.",
                4.0,
                ["Inventaire des tiers avec criticité",
                 "Clauses contractuelles de sécurité",
                 "Plans de sortie documentés"],
                maps_to=["A.5.19", "A.5.22", "MA05-20-09"], **_FIN),
        control("CRI-SUP", "Surveillance réglementaire et déclaration", "Supervision",
                "Les exigences réglementaires sectorielles sont suivies et les déclarations "
                "obligatoires sont produites dans les délais, avec une traçabilité des "
                "informations transmises.",
                4.0,
                ["Registre des obligations réglementaires",
                 "Preuve de déclarations déposées",
                 "Traçabilité des informations transmises"],
                maps_to=["A.5.31", "A.5.5"], **_FIN),
    ],
))

# ══════════════════════════════════════════════════════════════════════════
# CPS 230 — operational risk (APRA)
# ══════════════════════════════════════════════════════════════════════════
results.append(emit(
    id="cps-230",
    name="CPS 230 — Operational Risk Management (APRA)",
    version="2025",
    authority="Australian Prudential Regulation Authority (APRA)",
    source_url="",
    description=(
        "Exigences de gestion du risque opérationnel pour les entités régulées "
        "australiennes, couvrant la continuité d'activité, la gestion des prestataires de "
        "services critiques et le contrôle de la chaîne de dépendance."
    ),
    disclaimer=(
        "Ce fichier reformule les exigences prudentielles pour la préparation et ne "
        "reproduit pas le texte de la norme."
    ),
    extra={"granularity": "requirement", "category": "financial"},
    controls=[
        control("CPS230-OR", "Cadre de gestion du risque opérationnel",
                "Risque opérationnel",
                "Un cadre de gestion du risque opérationnel identifie les processus "
                "critiques, évalue les risques et définit des tolérances approuvées par "
                "l'organe de direction.",
                4.5,
                ["Cadre de risque opérationnel approuvé",
                 "Identification des processus critiques",
                 "Tolérances approuvées"],
                maps_to=["A.5.1", "A.5.8", "MA05-20-02"], **_FIN),
        control("CPS230-BC", "Continuité d'activité",
                "Continuité",
                "Un plan de continuité couvre les processus critiques et est testé "
                "périodiquement, avec des objectifs de reprise définis et une capacité de "
                "fonctionnement en mode dégradé documentée.",
                4.5,
                ["Plan de continuité approuvé",
                 "Preuve de test avec scénarios",
                 "Objectifs de reprise par processus"],
                maps_to=["A.5.29", "A.5.30", "A.8.13", "MA05-20-08"], **_FIN),
        control("CPS230-MAT", "Cartographie des dépendances critiques",
                "Dépendances",
                "Les dépendances critiques, y compris les services partagés et les "
                "prestataires tiers, sont cartographiées avec leur niveau de concentration et "
                "leur importance pour les processus critiques.",
                4.5,
                ["Cartographie des dépendances",
                 "Analyse de concentration",
                 "Lien dépendance vers processus critique"],
                maps_to=["A.5.21", "MA05-20-09"], **_FIN),
        control("CPS230-MSA", "Accords de service critiques",
                "Prestataires",
                "Chaque prestataire de service critique est couvert par un accord écrit "
                "incluant les niveaux de service, les obligations de notification, le droit "
                "d'audit et les modalités de sortie.",
                4.5,
                ["Accords de service critiques signés",
                 "Clause de notification et d'audit",
                 "Modalités de sortie définies"],
                maps_to=["A.5.19", "A.5.22", "MA05-20-09"], **_FIN),
        control("CPS230-SURV", "Surveillance et reporting des prestataires",
                "Surveillance",
                "La performance des prestataires critiques est surveillée avec des "
                "indicateurs définis, et les écarts déclenchent une action formelle suivie "
                "jusqu'à résolution.",
                4.0,
                ["Tableau de bord des indicateurs fournisseurs",
                 "Registre des écarts et actions",
                 "Preuve de suivi jusqu'à clôture"],
                maps_to=["A.5.22", "MA05-20-09"], **_FIN),
        control("CPS230-EXIT", "Plans de sortie exécutables",
                "Sortie",
                "Un plan de sortie réaliste existe pour chaque service critique, il est revu "
                "périodiquement et sa faisabilité est testée ou évaluée documentairement.",
                4.0,
                ["Plan de sortie par service critique",
                 "Preuve de revue ou de test",
                 "Évaluation de faisabilité"],
                maps_to=["A.5.22", "MA05-20-10"], **_FIN),
        control("CPS230-INC", "Gestion et notification des incidents",
                "Incidents",
                "Les incidents opérationnels significatifs sont gérés selon une procédure "
                "définie et notifiés à l'APRA dans les délais requis, avec une analyse des "
                "causes et des leçons documentées.",
                4.5,
                ["Procédure de gestion des incidents",
                 "Procédure de notification APRA",
                 "Analyses de causes racines"],
                maps_to=["A.5.26", "A.5.27", "MA05-20-07"], **_FIN),
    ],
))

# ══════════════════════════════════════════════════════════════════════════
# SOX ITGC
# ══════════════════════════════════════════════════════════════════════════
results.append(emit(
    id="sox-itgc",
    name="SOX ITGC — IT General Controls",
    version="404 / 302",
    authority="U.S. Securities and Exchange Commission / PCAOB",
    source_url="",
    description=(
        "Contrôles généraux informatiques qui soutiennent la fiabilité du reporting "
        "financier d'une société cotée aux États-Unis : gestion des accès, gestion des "
        "changements, exploitation et continuité."
    ),
    disclaimer=(
        "La conformité SOX est attestée par la direction et l'auditeur externe. Ce fichier "
        "reformule les contrôles généraux attendus pour la préparation ; "
        "l'application est conditionnée à la cotation de la société."
    ),
    extra={
        "granularity": "control-area",
        "category": "other",
        "coverage_note": "Quatre domaines ITGC. L'application réelle dépend du périmètre "
                        "des comptes significatifs et de l'évaluation de l'auditeur externe.",
    },
    controls=[
        control("ITGC-AC", "Gestion des accès et des privilèges",
                "Access to Programs and Data",
                "L'accès aux applications et données qui alimentent le reporting financier "
                "est contrôlé : approbation préalable, moindre privilège, revue périodique et "
                "retrait au départ.",
                5.0,
                ["Demandes d'accès approuvées",
                 "Preuve de revue périodique des habilitations",
                 "Preuve de retrait au départ"],
                maps_to=["A.5.15", "A.5.18", "A.8.2", "MA05-20-11"],
                applicability="conditional",
                condition="is_public_entity",
                guidance="Applicable aux sociétés soumises à l'attestation sur le contrôle interne."),
        control("ITGC-CHG", "Gestion des changements",
                "Program Changes",
                "Les changements affectant les applications financières sont autorisés, "
                "testés et approuvés avant mise en production, avec une séparation entre "
                "développement et production.",
                5.0,
                ["Tickets de changement avec approbations",
                 "Preuve de test avant mise en production",
                 "Séparation des environnements"],
                maps_to=["A.8.32", "A.8.31", "A.5.3", "MA05-20-05"],
                applicability="conditional",
                condition="is_public_entity",
                guidance="Applicable aux sociétés soumises à l'attestation sur le contrôle interne."),
        control("ITGC-OPS", "Exploitation et traitement des tâches",
                "Computer Operations",
                "Les traitements planifiés qui alimentent le reporting sont surveillés, les "
                "échecs sont détectés et traités, et les journaux d'exploitation sont "
                "conservés.",
                4.0,
                ["Calendrier des traitements planifiés",
                 "Preuve de surveillance et de traitement des échecs",
                 "Journaux d'exploitation conservés"],
                maps_to=["A.8.16", "A.8.15"],
                applicability="conditional",
                condition="is_public_entity",
                guidance="Applicable aux sociétés soumises à l'attestation sur le contrôle interne."),
        control("ITGC-BCP", "Sauvegarde et continuité",
                "Backup and Recovery",
                "Les données financières sont sauvegardées et la restauration est testée "
                "périodiquement, avec un plan de continuité couvrant les systèmes de "
                "reporting.",
                4.5,
                ["Politique de sauvegarde",
                 "Preuve de restauration testée",
                 "Plan de continuité des systèmes financiers"],
                maps_to=["A.8.13", "A.5.30", "MA05-20-08"],
                applicability="conditional",
                condition="is_public_entity",
                guidance="Applicable aux sociétés soumises à l'attestation sur le contrôle interne."),
    ],
))

# ══════════════════════════════════════════════════════════════════════════
# TISAX — automotive (VDA ISA)
# ══════════════════════════════════════════════════════════════════════════
results.append(emit(
    id="tisax",
    name="TISAX — Trusted Information Security Assessment Exchange",
    version="ISA 6",
    authority="ENX Association / VDA",
    source_url="",
    description=(
        "Exigences d'évaluation de la sécurité de l'information pour l'industrie "
        "automobile, fondées sur l'ISO 27001 et complétées par des exigences de "
        "prototype et de gestion des données de partenaires, requises par les "
        "constructeurs européens."
    ),
    disclaimer=(
        "L'évaluation est réalisée par un auditeur TISAX agréé et partagée via la "
        "plateforme ENX. Ce fichier reformule les domaines pour la préparation."
    ),
    extra={"granularity": "assessment-area", "category": "security"},
    controls=[
        control("TISAX-IS", "Politique et organisation de la sécurité",
                "Information Security",
                "Une politique de sécurité de l'information est définie, approuvée et "
                "diffusée, avec des responsabilités attribuées et une revue périodique.",
                4.0,
                ["Politique approuvée et diffusée",
                 "Organigramme des responsabilités",
                 "Preuve de revue périodique"],
                maps_to=["A.5.1", "A.5.4"]),
        control("TISAX-PROTO", "Protection des prototypes",
                "Prototype Protection",
                "Les prototypes, véhicules d'essai et composants non divulgués sont protégés "
                "physiquement et logiquement, avec un accès restreint, une traçabilité et des "
                "règles de sortie des locaux.",
                5.0,
                ["Inventaire des prototypes et lieux de stockage",
                 "Liste nominative des accès autorisés",
                 "Procédure de sortie et d'escorte"],
                maps_to=["A.7.2", "A.7.6", "A.5.12"]),
        control("TISAX-DATA", "Gestion des données de partenaires",
                "Handling of Data",
                "Les données fournies par les partenaires sont classifiées, utilisées "
                "uniquement dans le cadre convenu, et supprimées ou restituées à l'échéance "
                "contractuelle.",
                4.5,
                ["Registre des données de partenaires avec classification",
                 "Preuve de conformité aux conditions d'usage",
                 "Certificat de suppression ou de restitution"],
                maps_to=["A.5.12", "A.8.10", "MA09-08-07"]),
        control("TISAX-SUP", "Sécurité des fournisseurs",
                "Supplier Security",
                "Les fournisseurs ayant accès à des actifs sensibles sont évalués avant "
                "contractualisation et soumis à des exigences de sécurité contractuelles.",
                4.0,
                ["Évaluations fournisseurs",
                 "Clauses de sécurité contractuelles",
                 "Registre des fournisseurs sensibles"],
                maps_to=["A.5.19", "MA09-08-03"]),
        control("TISAX-ID", "Gestion des identités et des accès",
                "Identity and Access",
                "L'accès aux actifs sensibles est contrôlé par des comptes nominatifs, un "
                "moindre privilège, une authentification renforcée et une révocation "
                "effective.",
                4.5,
                ["Matrice des accès",
                 "Configuration MFA",
                 "Preuve de révocation"],
                maps_to=["A.8.2", "A.8.5", "MA05-20-11"]),
        control("TISAX-OPS", "Exploitation et sécurité technique",
                "IT Security",
                "Les systèmes sont durcis, protégés contre les malwares, sauvegardés et "
                "surveillés, avec une gestion des correctifs et des journaux.",
                4.0,
                ["Configuration durcie de référence",
                 "Preuve de sauvegarde testée",
                 "Configuration de journalisation et de surveillance"],
                maps_to=["A.8.9", "A.8.7", "A.8.13"]),
        control("TISAX-INC", "Gestion des incidents et continuité",
                "Incidents and Continuity",
                "Les incidents de sécurité sont traités selon une procédure définie, et les "
                "partenaires concernés sont informés dans les délais convenus, avec un plan "
                "de continuité testé.",
                4.5,
                ["Procédure de gestion des incidents",
                 "Clause de notification partenaire",
                 "Plan de continuité testé"],
                maps_to=["A.5.26", "A.5.29", "MA05-20-07"]),
        control("TISAX-COMP", "Conformité et protection des données",
                "Compliance",
                "Les obligations légales et contractuelles applicables, notamment en matière "
                "de protection des données, sont identifiées et respectées, avec une "
                "traçabilité.",
                4.0,
                ["Registre des obligations",
                 "Preuve de conformité aux exigences de protection des données",
                 "Registre de traitement des données personnelles"],
                maps_to=["A.5.31", "A.5.34", "MA09-08-01"]),
    ],
))

# ══════════════════════════════════════════════════════════════════════════
# BSI C5 — German cloud security criteria
# ══════════════════════════════════════════════════════════════════════════
results.append(emit(
    id="bsi-c5",
    name="BSI C5 — Cloud Computing Compliance Criteria Catalogue",
    version="2020",
    authority="Bundesamt für Sicherheit in der Informationstechnik (BSI)",
    source_url="",
    description=(
        "Catalogue de critères du BSI pour l'attestation de sécurité des fournisseurs de "
        "services cloud, organisé en domaines couvrant l'organisation, la sécurité "
        "opérationnelle, la conformité et la gestion des fournisseurs."
    ),
    disclaimer=(
        "L'attestation C5 est délivrée par un auditeur externe selon le référentiel BSI. "
        "Ce fichier reformule les domaines de critères pour la préparation."
    ),
    extra={
        "granularity": "criterion-area",
        "category": "security",
        "coverage_note": "Domaines de critères. Le catalogue BSI détaille davantage de "
                        "critères par domaine ; ils ne sont pas individualisés ici.",
    },
    controls=[
        control("C5-OIS", "Politique et organisation de la sécurité",
                "OIS — Organisation",
                "Une politique de sécurité définie et approuvée couvre le service cloud, avec "
                "des responsabilités attribuées, une revue annuelle et une séparation des "
                "tâches.",
                4.0,
                ["Politique de sécurité du service cloud",
                 "Matrice des responsabilités",
                 "Preuve de revue annuelle"],
                maps_to=["A.5.1", "A.5.3"]),
        control("C5-PSS", "Sécurité du personnel",
                "PSS — Personnel",
                "Le personnel est sélectionné selon des critères définis, formé à ses "
                "responsabilités et soumis à des obligations de confidentialité, avec une "
                "révocation d'accès au départ.",
                3.5,
                ["Procédure de sélection",
                 "Registre de formation",
                 "Preuve de révocation au départ"],
                maps_to=["A.6.1", "A.6.2", "A.6.3"]),
        control("C5-AM", "Gestion des actifs du fournisseur",
                "AM — Asset Management",
                "Les actifs utilisés pour fournir le service cloud sont inventoriés, "
                "classifiés et associés à un propriétaire, y compris les composants "
                "hébergés par des tiers.",
                4.0,
                ["Inventaire des actifs du service",
                 "Classification et propriétaires",
                 "Couverture des composants tiers"],
                maps_to=["A.5.9", "A.5.12"]),
        control("C5-PHY", "Sécurité physique",
                "PHY — Physical Security",
                "Les centres de données et locaux techniques sont protégés contre l'accès non "
                "autorisé et les menaces environnementales, avec surveillance et traçabilité.",
                4.0,
                ["Plan des zones de sécurité",
                 "Journal des accès physiques",
                 "Preuve de protection environnementale"],
                maps_to=["A.7.2", "A.7.4", "A.7.5"]),
        control("C5-OPS", "Exploitation et sécurité opérationnelle",
                "OPS — Operations",
                "Le service est exploité selon des procédures documentées : surveillance, "
                "gestion des changements, séparation des environnements et protection contre "
                "les malwares.",
                4.5,
                ["Procédures d'exploitation",
                 "Procédure de changement",
                 "Preuve de séparation des environnements"],
                maps_to=["A.8.32", "A.8.31", "A.8.9"]),
        control("C5-IDM", "Gestion des identités et des accès",
                "IDM — Identity",
                "L'accès au service et à ses composants d'administration suit un moindre "
                "privilège, avec authentification renforcée et revue périodique.",
                4.5,
                ["Matrice des accès d'administration",
                 "Configuration MFA",
                 "Preuve de revue des habilitations"],
                maps_to=["A.8.2", "A.8.5", "MA05-20-11"]),
        control("C5-CRY", "Cryptographie et gestion des clés",
                "CRY — Cryptography",
                "Les données sont chiffrées en transit et au repos avec des algorithmes "
                "approuvés, et les clés sont protégées et gérées selon un cycle de vie défini.",
                4.5,
                ["Politique cryptographique",
                 "Inventaire des clés et algorithmes",
                 "Procédure de rotation"],
                maps_to=["A.8.24", "MA09-08-06"]),
        control("C5-COM", "Sécurité des communications et réseaux",
                "COM — Communications",
                "Les réseaux sont segmentés et protégés, et les interfaces du service cloud "
                "sont durcies et surveillées.",
                4.0,
                ["Schéma de segmentation réseau",
                 "Configuration durcie des interfaces",
                 "Preuve de surveillance du trafic"],
                maps_to=["A.8.20", "A.8.22", "MA05-20-12"]),
        control("C5-DEV", "Développement et acquisition sécurisés",
                "DEV — Development",
                "Le développement suit un cycle sécurisé avec revue de code, gestion des "
                "vulnérabilités applicatives et contrôle des composants tiers.",
                4.0,
                ["Guide de développement sécurisé",
                 "Preuve de revue de code",
                 "Inventaire des composants tiers"],
                maps_to=["A.8.25", "A.8.28", "MA05-20-05"]),
        control("C5-SUP", "Gestion des fournisseurs",
                "SUP — Suppliers",
                "Les fournisseurs contribuant au service sont évalués et suivis, avec des "
                "exigences de sécurité contractuelles et un suivi des niveaux de service.",
                3.5,
                ["Évaluations fournisseurs",
                 "Clauses contractuelles de sécurité",
                 "Suivi des niveaux de service"],
                maps_to=["A.5.19", "A.5.22", "MA05-20-09"]),
        control("C5-INC", "Gestion des incidents",
                "INC — Incidents",
                "Les incidents de sécurité sont détectés, traités et documentés, et les "
                "clients sont informés selon les engagements contractuels.",
                4.5,
                ["Plan de réponse aux incidents",
                 "Clause de notification client",
                 "Registre des incidents"],
                maps_to=["A.5.26", "MA05-20-07"]),
        control("C5-BCM", "Continuité et résilience",
                "BCM — Continuity",
                "La continuité du service est planifiée et testée, avec des objectifs de "
                "reprise définis et communiqués aux clients.",
                4.0,
                ["Plan de continuité",
                 "Preuve de test",
                 "Objectifs RTO/RPO communiqués"],
                maps_to=["A.5.29", "A.5.30", "A.8.13"]),
        control("C5-COM2", "Conformité et protection des données",
                "COM — Compliance",
                "Le fournisseur démontre sa conformité aux obligations applicables, "
                "notamment en matière de localisation et de protection des données, avec une "
                "traçabilité des traitements.",
                4.0,
                ["Registre des obligations légales",
                 "Preuve de conformité protection des données",
                 "Cartographie de localisation des données"],
                maps_to=["A.5.31", "A.5.34", "MA09-08-01"]),
        control("C5-POR", "Portabilité et réversibilité",
                "POR — Portability",
                "Le client peut récupérer ses données dans un format exploitable et obtenir "
                "leur suppression à la fin du contrat, selon des modalités documentées.",
                3.5,
                ["Procédure de restitution des données",
                 "Certificat de suppression",
                 "Documentation du format d'export"],
                maps_to=["A.8.10", "MA05-20-09"]),
    ],
))

# ══════════════════════════════════════════════════════════════════════════
# AWS FTR — Foundational Technical Review
# ══════════════════════════════════════════════════════════════════════════
results.append(emit(
    id="aws-ftr",
    name="AWS Foundational Technical Review (FTR)",
    version="2024",
    authority="Amazon Web Services",
    source_url="",
    description=(
        "Revue technique de référence exigée des partenaires AWS pour valider les bonnes "
        "pratiques de sécurité et de fiabilité d'une charge de travail hébergée sur AWS, "
        "prérequis aux programmes partenaires."
    ),
    disclaimer=(
        "Référentiel de partenaire privé. Ce fichier reformule les exigences publiquement "
        "décrites ; le référentiel AWS courant prévaut."
    ),
    extra={"granularity": "check-area", "category": "security"},
    controls=[
        control("FTR-1", "Gestion des accès et moindre privilège",
                "Security — Access",
                "L'accès aux ressources AWS est géré par des identités nominatives avec "
                "moindre privilège, absence de clés d'accès longue durée et MFA sur les "
                "comptes à privilèges.",
                4.5,
                ["Inventaire des identités et rôles",
                 "Preuve d'absence de secrets statiques",
                 "Configuration MFA sur les comptes privilégiés"],
                maps_to=["A.8.2", "A.8.5", "MA05-20-11"]),
        control("FTR-2", "Sécurité du réseau et segmentation",
                "Security — Network",
                "Les ressources sont placées dans des sous-réseaux privés, les groupes de "
                "sécurité suivent un moindre privilège, et l'exposition publique est "
                "justifiée et limitée.",
                4.0,
                ["Schéma réseau et sous-réseaux",
                 "Règles de groupes de sécurité revues",
                 "Inventaire des points d'exposition publique"],
                maps_to=["A.8.20", "A.8.22", "MA05-20-12"]),
        control("FTR-3", "Chiffrement au repos et en transit",
                "Security — Encryption",
                "Les données sont chiffrées au repos avec des clés gérées et en transit par "
                "des canaux chiffrés, y compris pour les communications entre services.",
                4.5,
                ["Preuve de chiffrement au repos",
                 "Gestion des clés documentée",
                 "Preuve de TLS entre services"],
                maps_to=["A.8.24", "MA09-08-06"]),
        control("FTR-4", "Journalisation et surveillance",
                "Security — Logging",
                "Les journaux d'audit des services sont activés et centralisés, avec une "
                "conservation définie et une surveillance des événements de sécurité.",
                4.0,
                ["Configuration de journalisation centralisée",
                 "Durée de conservation",
                 "Configuration d'alerte sur événements"],
                maps_to=["A.8.15", "A.8.16", "MA05-20-06"]),
        control("FTR-5", "Gestion des vulnérabilités et des correctifs",
                "Security — Vulnerabilities",
                "Les instances et conteneurs sont analysés régulièrement, les correctifs sont "
                "appliqués selon un délai défini, et les images de base sont maintenues à jour.",
                4.0,
                ["Rapports d'analyse de vulnérabilités",
                 "Délais de correction",
                 "Politique de mise à jour des images"],
                maps_to=["A.8.8", "A.8.19", "MA05-20-02"]),
        control("FTR-6", "Fiabilité et architecture résiliente",
                "Reliability",
                "L'architecture est déployée sur plusieurs zones de disponibilité, avec des "
                "sauvegardes testées, une surveillance de la santé et une capacité de "
                "rétablissement documentée.",
                4.0,
                ["Schéma multi-zone",
                 "Preuve de restauration testée",
                 "Configuration de surveillance et d'alerte"],
                maps_to=["A.5.29", "A.5.30", "A.8.13", "MA05-20-08"]),
        control("FTR-7", "Infrastructure as code et gestion des changements",
                "Operational Excellence",
                "L'infrastructure est définie en code et versionnée, les déploiements sont "
                "automatisés et réversibles, et les changements sont tracés.",
                3.5,
                ["Dépôt d'infrastructure as code",
                 "Pipeline de déploiement avec traçabilité",
                 "Procédure de retour arrière"],
                maps_to=["A.8.32", "A.8.31"]),
        control("FTR-8", "Sécurité du compte et détection des menaces",
                "Security — Account",
                "Le compte AWS est configuré avec les services de détection de menaces, une "
                "surveillance de la conformité et une alerte sur les activités inhabituelles.",
                4.0,
                ["Configuration de détection des menaces",
                 "Rapport de conformité du compte",
                 "Alertes sur activités inhabituelles"],
                maps_to=["A.8.16", "MA05-20-06"]),
    ],
))

# ══════════════════════════════════════════════════════════════════════════
# MVSP — Minimum Viable Secure Product
# ══════════════════════════════════════════════════════════════════════════
results.append(emit(
    id="mvsp",
    name="MVSP — Minimum Viable Secure Product",
    version="1.0",
    authority="MVSP consortium (contributeurs industriels)",
    source_url="",
    description=(
        "Liste de contrôle minimale de sécurité pour l'achat et la fourniture de logiciels "
        "B2B, organisée en quatorze domaines. Conçue pour être évaluée par un questionnaire "
        "que l'acheteur peut traiter rapidement."
    ),
    disclaimer=(
        "Référentiel issu d'un consortium, non certifiant. Ce fichier reformule les "
        "quatorze domaines pour l'auto-évaluation."
    ),
    extra={"granularity": "domain", "category": "security"},
    controls=[
        control("MVSP-01", "Sécurité du personnel",
                "Personnel",
                "Le fournisseur applique un processus de sélection du personnel, des "
                "obligations de confidentialité et une formation de sécurité pour les "
                "personnes accédant aux données client.",
                3.0,
                ["Politique de sélection",
                 "Clause de confidentialité",
                 "Registre de formation de sécurité"],
                maps_to=["A.6.1", "A.6.2", "A.6.3"]),
        control("MVSP-02", "Accès au produit et au support",
                "Product Access",
                "L'accès aux systèmes du produit et au support est contrôlé par des comptes "
                "nominatifs, MFA et moindre privilège, avec revue périodique.",
                4.0,
                ["Matrice des accès",
                 "Configuration MFA",
                 "Preuve de revue des habilitations"],
                maps_to=["A.8.2", "A.8.5", "MA05-20-11"]),
        control("MVSP-03", "Sécurité des applications",
                "Application Security",
                "Le fournisseur dispose d'un programme de développement sécurisé : revue de "
                "code, analyse statique et dynamique, gestion des dépendances et traitement "
                "des vulnérabilités.",
                4.0,
                ["Programme de développement sécurisé",
                 "Rapports d'analyse statique",
                 "Inventaire des dépendances avec vulnérabilités"],
                maps_to=["A.8.25", "A.8.28", "MA05-20-05"]),
        control("MVSP-04", "Chiffrement",
                "Encryption",
                "Les données client sont chiffrées en transit et au repos, avec des "
                "algorithmes conformes et une gestion des clés documentée.",
                4.5,
                ["Preuve de chiffrement en transit et au repos",
                 "Politique de gestion des clés"],
                maps_to=["A.8.24", "MA09-08-06"]),
        control("MVSP-05", "Gestion des surfaces d'attaque",
                "Attack Surface",
                "Les services et interfaces exposés sont inventoriés, durcis et surveillés, "
                "avec une revue des expositions publiques.",
                4.0,
                ["Inventaire des services exposés",
                 "Configuration durcie",
                 "Preuve de revue des expositions"],
                maps_to=["A.8.20", "A.8.9"]),
        control("MVSP-06", "Journalisation et surveillance",
                "Logging",
                "Les événements de sécurité sont journalisés et surveillés, avec une capacité "
                "de détection d'activité anormale et une durée de conservation définie.",
                3.5,
                ["Sources de journaux",
                 "Durée de conservation",
                 "Configuration d'alerte"],
                maps_to=["A.8.15", "A.8.16", "MA05-20-06"]),
        control("MVSP-07", "Qualité de l'infrastructure",
                "Infrastructure",
                "L'infrastructure est durcie selon une configuration de référence, "
                "régulièrement analysée et maintenue à jour.",
                3.5,
                ["Configuration durcie de référence",
                 "Rapports d'analyse d'infrastructure",
                 "Politique de mise à jour"],
                maps_to=["A.8.9", "A.8.8"]),
        control("MVSP-08", "Gestion des vulnérabilités",
                "Vulnerability Management",
                "Un programme de gestion des vulnérabilités identifie et corrige les "
                "faiblesses selon des délais définis par criticité, avec suivi des exceptions.",
                4.0,
                ["Programme de gestion des vulnérabilités",
                 "Délais de correction par criticité",
                 "Registre des exceptions"],
                maps_to=["A.8.8", "MA05-20-02"]),
        control("MVSP-09", "Sécurité physique",
                "Physical Security",
                "Les installations hébergeant les services sont protégées par un contrôle "
                "d'accès physique tracé et des protections environnementales.",
                3.0,
                ["Contrôle d'accès physique",
                 "Journal des accès",
                 "Protections environnementales"],
                maps_to=["A.7.2", "A.7.4"]),
        control("MVSP-10", "Confidentialité des données client",
                "Data Confidentiality",
                "Les données client sont traitées selon les finalités convenues, avec une "
                "durée de conservation définie et une suppression prouvable à l'échéance.",
                4.0,
                ["Finalités de traitement documentées",
                 "Durée de conservation",
                 "Preuve de suppression"],
                maps_to=["A.5.34", "A.8.10", "MA09-08-07"]),
        control("MVSP-11", "Réponse aux incidents",
                "Incident Response",
                "Un processus de réponse aux incidents est défini, avec un engagement de "
                "notification au client et un retour d'expérience documenté.",
                4.0,
                ["Procédure de réponse aux incidents",
                 "Engagement de notification client",
                 "Post-mortems"],
                maps_to=["A.5.26", "MA05-20-07"]),
        control("MVSP-12", "Gestion des correctifs",
                "Patch Management",
                "Les correctifs de sécurité sont appliqués selon un calendrier défini et un "
                "délai maximum par criticité, avec une traçabilité.",
                3.5,
                ["Politique de gestion des correctifs avec délais",
                 "Preuve d'application dans les délais"],
                maps_to=["A.8.8", "MA05-20-02"]),
        control("MVSP-13", "Contrôle des sous-traitants",
                "Subprocessors",
                "Les sous-traitants ultérieurs sont listés, évalués et soumis aux mêmes "
                "obligations de sécurité, avec une notification préalable en cas de changement.",
                3.5,
                ["Liste des sous-traitants ultérieurs",
                 "Évaluation de sécurité des sous-traitants",
                 "Procédure de notification de changement"],
                maps_to=["A.5.19", "MA09-08-03"]),
        control("MVSP-14", "Transparence et conformité",
                "Compliance",
                "Le fournisseur documente sa conformité (attestation indépendante, "
                "certification ou questionnaire) et la communique à ses clients sous accord de "
                "confidentialité.",
                3.0,
                ["Rapport d'attestation ou questionnaire complété",
                 "Procédure de communication sous accord de confidentialité"],
                maps_to=["A.5.35"]),
    ],
))

# ══════════════════════════════════════════════════════════════════════════
# ISO 9001 — quality management
# ══════════════════════════════════════════════════════════════════════════
results.append(emit(
    id="iso-9001",
    name="ISO 9001:2015 — Management de la qualité",
    version="2015",
    authority="ISO",
    source_url="",
    description=(
        "Exigences d'un système de management de la qualité, structuré selon "
        "l'approche processus et l'amélioration continue (cycle PDCA). Utile lorsque "
        "l'acheteur exige une démonstration de maîtrise qualité en complément de la "
        "sécurité de l'information."
    ),
    disclaimer=(
        "La certification est délivrée par un organisme accrédité. Ce fichier reformule "
        "les exigences pour l'évaluation et ne reproduit pas le texte normatif sous "
        "copyright ISO."
    ),
    extra={"granularity": "clause", "category": "other"},
    controls=[
        control("QMS-4", "Contexte et périmètre du système de management",
                "Clause 4 — Contexte",
                "Le contexte de l'organisation, les parties intéressées pertinentes et le "
                "périmètre du système de management sont déterminés et documentés, avec les "
                "processus nécessaires et leurs interactions.",
                3.0,
                ["Analyse du contexte et des parties intéressées",
                 "Périmètre documenté",
                 "Cartographie des processus"],
                maps_to=["A.5.1"]),
        control("QMS-5", "Leadership, politique et responsabilités",
                "Clause 5 — Leadership",
                "La direction démontre son leadership en établissant une politique qualité, "
                "en attribuant les responsabilités et en s'assurant que les objectifs sont "
                "compatibles avec le contexte de l'organisation.",
                4.0,
                ["Politique qualité approuvée",
                 "Attribution des responsabilités",
                 "Preuve d'implication de la direction"],
                maps_to=["A.5.1", "A.5.4"]),
        control("QMS-6", "Planification des risques et objectifs",
                "Clause 6 — Planification",
                "Les risques et opportunités sont identifiés et traités, les objectifs qualité "
                "sont mesurables et planifiés, et les changements du système sont maîtrisés.",
                4.0,
                ["Registre des risques et opportunités",
                 "Objectifs qualité mesurables",
                 "Planification des changements"],
                maps_to=["A.5.8", "MA05-20-02"]),
        control("QMS-7", "Ressources, compétences et information documentée",
                "Clause 7 — Support",
                "Les ressources nécessaires sont déterminées, les compétences requises sont "
                "définies et vérifiées, et l'information documentée est maîtrisée (création, "
                "diffusion, mise à jour, conservation).",
                3.5,
                ["Matrice de compétences",
                 "Registre de formation",
                 "Procédure de maîtrise documentaire"],
                maps_to=["A.6.3", "A.5.37"]),
        control("QMS-8", "Réalisation des activités opérationnelles",
                "Clause 8 — Opérations",
                "Les activités opérationnelles sont planifiées et maîtrisées, les exigences "
                "client sont revues, et les prestataires externes sont évalués et surveillés.",
                4.0,
                ["Procédures opérationnelles",
                 "Preuve de revue des exigences client",
                 "Évaluation des prestataires externes"],
                maps_to=["A.5.19", "A.5.37"]),
        control("QMS-9", "Évaluation de la performance et satisfaction client",
                "Clause 9 — Performance",
                "La performance est surveillée et mesurée, les audits internes sont réalisés "
                "à intervalle planifié, et la satisfaction client est évaluée puis exploitée.",
                4.0,
                ["Tableau de bord des indicateurs",
                 "Rapports d'audit interne",
                 "Mesure de la satisfaction client"],
                maps_to=["A.5.35", "A.8.16"]),
        control("QMS-10", "Amélioration continue",
                "Clause 10 — Amélioration",
                "Les non-conformités sont traitées avec actions correctives vérifiées, et "
                "l'efficacité du système est améliorée de manière continue.",
                4.0,
                ["Registre des non-conformités",
                 "Actions correctives avec vérification d'efficacité",
                 "Preuve d'amélioration continue"],
                maps_to=["A.5.36", "A.5.27"]),
    ],
))

# ══════════════════════════════════════════════════════════════════════════
# Custom frameworks
#
# Owned by scripts/gen_custom_frameworks.py, which emits the 20-control
# starter scaffold. Defining it here too meant whichever generator ran
# last won, and running the batches in order wiped the scaffold.
# ══════════════════════════════════════════════════════════════════════════

# ------------------------------------------------------------------ validate
sys.exit(report(results))
