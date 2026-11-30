"""Batch 1 — AI governance and Privacy frameworks.

Authoring note on `source_url`: these entries name the publishing authority in
`authority` and leave `source_url` empty. That is deliberate — a dataset should
not embed third-party links that a deployment may not be able to reach, and the
citation an auditor needs is the authority plus the version, both of which are
present. Where a customer wants deep links, they belong in a per-tenant reference
field, not in shipped framework data.

Granularity is stated explicitly on every file. Where the source document is a
functional outline rather than a flat control list, the dataset says so in
`granularity`, so nobody reads a family-level set as a control-level one.
"""

from __future__ import annotations

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from _framework_authoring import check_maps_to, control, emit, report  # noqa: E402

results: list[dict] = []

# ══════════════════════════════════════════════════════════════════════════
# EU AI ACT — Regulation (EU) 2024/1689
# ══════════════════════════════════════════════════════════════════════════
results.append(emit(
    id="eu-ai-act",
    name="EU AI Act — Règlement (UE) 2024/1689",
    version="2024/1689",
    authority="Union européenne — Parlement et Conseil",
    source_url="",
    description=(
        "Obligations du règlement européen sur l'intelligence artificielle, structurées "
        "par rôle (fournisseur, déployeur) et par niveau de risque. La sélection couvre "
        "les interdictions d'usage et les obligations applicables à un fournisseur ou "
        "déployeur de système d'IA à haut risque."
    ),
    disclaimer=(
        "Ce fichier est une reformulation opérationnelle destinée à l'évaluation. Il ne "
        "reproduit pas le texte du règlement. La qualification d'un système en haut risque "
        "relève d'une analyse juridique et non de cette liste."
    ),
    extra={"granularity": "article", "category": "ai"},
    controls=[
        control("AIA-5", "Pratiques d'IA interdites",
                "Art. 5 — Interdictions",
                "Aucun système d'IA pratiquant une manipulation préjudiciable, une exploitation "
                "de vulnérabilité, une notation sociale généralisée ou une identification "
                "biométrique non ciblée n'est mis sur le marché ou utilisé. L'organisation sait "
                "lesquels de ses usages tombent sous ces interdictions et une revue bloque la "
                "mise en service.",
                5.0,
                ["Inventaire des cas d'usage IA avec qualification art. 5",
                 "Procédure de blocage avant mise en service",
                 "Trace de revue juridique de chaque cas d'usage"],
                maps_to=["A.5.8"]),
        control("AIA-6", "Classification des systèmes à haut risque",
                "Art. 6-7 — Classification",
                "Chaque système d'IA est qualifié au regard des annexes I et II, et sa "
                "qualification est documentée avec sa justification. Un système qui satisfait "
                "une condition de l'annexe III est traité comme haut risque jusqu'à preuve "
                "documentée du contraire.",
                4.0,
                ["Registre de classification avec justification par système",
                 "Référentiel de décision annexe III",
                 "Preuve de revue lors d'un changement de finalité"],
                maps_to=["A.5.9", "A.5.8"]),
        control("AIA-9", "Système de gestion des risques",
                "Art. 9 — Gestion des risques",
                "Un processus continu de gestion des risques est établi, documenté et maintenu "
                "pour toute la durée de vie du système : identification des risques connus et "
                "raisonnablement prévisibles, mesures d'atténuation, et acceptation explicite "
                "des risques résiduels par une personne nommée.",
                5.0,
                ["Registre des risques IA avec mesures d'atténuation",
                 "Preuve d'acceptation du risque résiduel par un responsable nommé",
                 "Trace de revue à chaque évolution du modèle"],
                maps_to=["A.5.8", "A.8.8", "MA05-20-02"]),
        control("AIA-10", "Gouvernance des données d'entraînement",
                "Art. 10 — Données et gouvernance",
                "Les jeux de données d'entraînement, de validation et de test sont définis, "
                "documentés et soumis à des contrôles de qualité : pertinence, représentativité, "
                "absence de biais préjudiciable, et conformité aux règles de protection des "
                "données.",
                4.5,
                ["Fiche descriptive de chaque jeu de données",
                 "Rapport de contrôle de biais et de représentativité",
                 "Preuve de base légale pour les données personnelles utilisées"],
                maps_to=["A.8.11", "MA09-08-06", "MA09-08-12"]),
        control("AIA-11", "Documentation technique",
                "Art. 11 — Documentation technique",
                "Une documentation technique est établie avant la mise sur le marché et tenue à "
                "jour : description du système, usage prévu, architecture, données, métriques de "
                "performance, limites connues et mesures de cybersécurité.",
                3.5,
                ["Documentation technique versionnée par système",
                 "Preuve de mise à jour après changement majeur"],
                maps_to=["A.5.37"]),
        control("AIA-12", "Enregistrement automatique des événements",
                "Art. 12 — Tenue de registres",
                "Le système enregistre automatiquement les événements utiles à la traçabilité de "
                "son fonctionnement, avec une capacité d'identification des situations pouvant "
                "présenter un risque. Les journaux sont protégés contre l'altération.",
                4.0,
                ["Configuration de journalisation du système IA",
                 "Preuve d'intégrité des journaux et durée de conservation"],
                maps_to=["A.8.15", "MA05-20-06"]),
        control("AIA-13", "Transparence et information des déployeurs",
                "Art. 13 — Transparence",
                "Le système est accompagné d'une notice d'utilisation indiquant ses "
                "caractéristiques, ses performances, ses limites et les mesures de supervision "
                "attendues, dans un langage compréhensible par le déployeur.",
                3.5,
                ["Notice d'utilisation livrée avec le système",
                 "Preuve de remise au déployeur"],
                maps_to=["A.5.37"]),
        control("AIA-14", "Supervision humaine",
                "Art. 14 — Supervision humaine",
                "Le système est conçu pour être effectivement supervisé par des personnes : "
                "capacité d'interrompre, de corriger et de ne pas suivre une sortie. La "
                "supervision n'est pas une formalité documentaire mais un contrôle opérationnel "
                "testé.",
                5.0,
                ["Description des mécanismes d'arrêt et de reprise",
                 "Preuve de test de la supervision humaine",
                 "Désignation nominative des superviseurs formés"],
                maps_to=["A.5.4", "A.8.2"]),
        control("AIA-15", "Exactitude, robustesse et cybersécurité",
                "Art. 15 — Exactitude et robustesse",
                "Le système atteint des niveaux d'exactitude documentés et résiste aux erreurs, "
                "aux incohérences et aux tentatives d'altération, y compris les attaques par "
                "empoisonnement de données ou par exemple adversarial.",
                4.5,
                ["Métriques d'exactitude et de robustesse mesurées",
                 "Résultats de tests adversariaux",
                 "Analyse de risque de sécurité du modèle"],
                maps_to=["A.8.8", "A.8.25", "A.8.29"]),
        control("AIA-16", "Système de management de la qualité",
                "Art. 16-17 — SMQ",
                "Un système de management de la qualité couvre la conformité réglementaire : "
                "politique, responsabilités, procédures de conception et de vérification, "
                "gestion des non-conformités et traçabilité documentaire.",
                3.5,
                ["Manuel qualité couvrant les exigences art. 17",
                 "Registre des non-conformités et actions correctives"],
                maps_to=["A.5.1", "A.5.36"]),
        control("AIA-26", "Obligations du déployeur",
                "Art. 26 — Déployeurs",
                "Lorsque l'organisation utilise un système d'IA à haut risque, elle applique les "
                "instructions du fournisseur, surveille le fonctionnement, conserve les journaux "
                "et informe les personnes concernées lorsque le système prend des décisions les "
                "affectant.",
                4.0,
                ["Preuve d'application de la notice fournisseur",
                 "Registre de surveillance et conservation des journaux",
                 "Information des personnes concernées"],
                maps_to=["A.5.34", "MA09-08-08"],
                applicability="conditional",
                condition="handles_personal_data",
                guidance="Ne s'applique qu'aux organisations qui déploient un système d'IA à haut risque."),
        control("AIA-27", "Analyse d'impact sur les droits fondamentaux",
                "Art. 27 — FRIA",
                "Avant la mise en service d'un système à haut risque dans certains domaines, une "
                "analyse d'impact sur les droits fondamentaux est réalisée et documentée, puis "
                "notifiée à l'autorité de surveillance du marché.",
                4.0,
                ["Analyse d'impact documentée",
                 "Preuve de notification à l'autorité"],
                maps_to=["A.5.34", "MA09-08-08"],
                applicability="conditional",
                condition="handles_personal_data or is_public_entity",
                guidance="Requise pour les déployeurs de systèmes à haut risque dans les domaines de l'annexe III."),
    ],
))

# ══════════════════════════════════════════════════════════════════════════
# NIST AI RMF 1.0
# ══════════════════════════════════════════════════════════════════════════
results.append(emit(
    id="nist-ai-rmf",
    name="NIST AI Risk Management Framework 1.0",
    version="1.0",
    authority="NIST — National Institute of Standards and Technology",
    source_url="",
    description=(
        "Cadre volontaire du NIST organisé en quatre fonctions — GOVERN, MAP, MEASURE, "
        "MANAGE — et en catégories. Chaque contrôle correspond à une catégorie du cadre, "
        "avec les résultats attendus pour une organisation qui l'applique."
    ),
    disclaimer=(
        "Cadre volontaire, non certifiant. Ce fichier suit les catégories publiées du cadre "
        "et ne reproduit pas le texte du NIST."
    ),
    extra={"granularity": "category", "category": "ai"},
    controls=[
        control("AI-GV-1", "Gouvernance et culture du risque IA",
                "GOVERN",
                "Des politiques, processus et responsabilités sont établis pour identifier, "
                "évaluer et gérer les risques liés à l'IA, avec une responsabilité nominative au "
                "niveau de la direction et une culture de communication des risques.",
                4.0,
                ["Politique de gestion du risque IA approuvée",
                 "Désignation nominative du responsable IA",
                 "Preuve de revue par la direction"],
                maps_to=["A.5.1", "A.5.4"]),
        control("AI-GV-2", "Cadre juridique et réglementaire identifié",
                "GOVERN",
                "Les obligations légales et réglementaires applicables aux systèmes d'IA utilisés "
                "sont identifiées et suivies, y compris en matière de protection des données et "
                "de non-discrimination.",
                3.5,
                ["Registre des obligations applicables",
                 "Preuve de veille réglementaire"],
                maps_to=["A.5.31", "MA09-08-01"]),
        control("AI-MP-1", "Contexte et finalité du système documentés",
                "MAP",
                "Le contexte d'usage, les parties prenantes affectées et la finalité du système "
                "sont documentés, y compris les bénéfices attendus et les conséquences d'un "
                "mauvais fonctionnement.",
                3.5,
                ["Fiche de cadrage par système (finalité, utilisateurs, impacts)",
                 "Analyse des parties prenantes affectées"],
                maps_to=["A.5.8"]),
        control("AI-MP-2", "Catégorisation et enregistrement des risques IA",
                "MAP",
                "Les risques liés à l'IA sont catégorisés et enregistrés, y compris les risques de "
                "biais, de mauvaise utilisation, de dérive de modèle et de sécurité des données "
                "d'entraînement.",
                4.0,
                ["Registre des risques IA par système",
                 "Critères de catégorisation documentés"],
                maps_to=["A.5.8", "MA05-20-02"]),
        control("AI-MS-1", "Méthodes de mesure et de suivi des risques",
                "MEASURE",
                "Des métriques et méthodes d'évaluation sont définies et appliquées pour mesurer "
                "les risques identifiés, avec des seuils qui déclenchent une action lorsqu'ils "
                "sont franchis.",
                4.0,
                ["Catalogue de métriques avec seuils",
                 "Rapports de mesure périodiques",
                 "Trace d'action déclenchée par un dépassement de seuil"],
                maps_to=["A.8.16"]),
        control("AI-MS-2", "Évaluation de la performance et des biais",
                "MEASURE",
                "La performance du système et l'absence de biais préjudiciable sont évaluées avec "
                "des jeux de test représentatifs, et les résultats sont conservés comme preuve.",
                4.0,
                ["Rapport d'évaluation de performance",
                 "Rapport d'analyse de biais sur jeux de test représentatifs"],
                maps_to=["A.8.29"]),
        control("AI-MG-1", "Traitement et réponse aux risques",
                "MANAGE",
                "Les risques évalués reçoivent une réponse documentée : atténuation, transfert, "
                "évitement ou acceptation, avec un responsable et une échéance. Les incidents "
                "liés à l'IA sont intégrés au processus de gestion des incidents.",
                4.0,
                ["Plan de traitement des risques IA",
                 "Intégration des incidents IA au registre d'incidents"],
                maps_to=["A.5.26", "MA05-20-07"]),
        control("AI-MG-2", "Amélioration continue et retour d'expérience",
                "MANAGE",
                "Les enseignements tirés du fonctionnement réel, des incidents et des évaluations "
                "alimentent une revue périodique du système et de ses contrôles.",
                3.0,
                ["Compte rendu de revue périodique",
                 "Registre des améliorations issues du retour d'expérience"],
                maps_to=["A.5.27"]),
    ],
))

# ══════════════════════════════════════════════════════════════════════════
# HIPAA
# ══════════════════════════════════════════════════════════════════════════
results.append(emit(
    id="hipaa",
    name="HIPAA — Health Insurance Portability and Accountability Act",
    version="2013 Omnibus",
    authority="U.S. Department of Health & Human Services (OCR)",
    source_url="",
    description=(
        "Obligations de la Security Rule (45 CFR 164.308, 164.310, 164.312), de la Privacy "
        "Rule et de la Breach Notification Rule. La sélection couvre les normes et les "
        "spécifications de mise en œuvre applicables à une entreprise technologique "
        "traitant des données de santé pour un client américain."
    ),
    disclaimer=(
        "HIPAA ne délivre pas de certification. Ce fichier est une reformulation des "
        "exigences réglementaires pour l'évaluation, sans reproduction du texte du CFR."
    ),
    extra={"granularity": "standard", "category": "privacy"},
    controls=[
        control("HIPAA-308a1", "Gestion de la sécurité et analyse de risque",
                "164.308(a)(1) — Administrative safeguards",
                "Une analyse de risque documentée est réalisée et mise à jour, et un plan de "
                "gestion des risques la suit. Les mesures de sécurité sont proportionnées au "
                "risque identifié et revues au moins annuellement.",
                4.5,
                ["Analyse de risque documentée et datée",
                 "Plan de gestion des risques avec échéances",
                 "Preuve de revue annuelle"],
                maps_to=["A.5.8", "MA05-20-02"]),
        control("HIPAA-308a3", "Formation et sensibilisation du personnel",
                "164.308(a)(5) — Administrative safeguards",
                "Le personnel reçoit une formation sur les procédures de sécurité et les menaces "
                "courantes, avec une sensibilisation aux malwares et une politique de gestion des "
                "identifiants. La formation est tracée et renouvelée.",
                3.0,
                ["Programme de formation avec contenu",
                 "Registre de participation",
                 "Preuve de renouvellement"],
                maps_to=["A.6.3"]),
        control("HIPAA-308a4", "Contrôles d'accès et gestion des habilitations",
                "164.308(a)(4) — Administrative safeguards",
                "L'accès aux informations de santé protégées est autorisé selon une procédure "
                "documentée, et les habilitations sont revues périodiquement puis révoquées au "
                "départ.",
                4.0,
                ["Procédure d'autorisation d'accès",
                 "Preuve de revue périodique des habilitations",
                 "Preuve de révocation au départ"],
                maps_to=["A.5.18", "A.8.2", "MA05-20-11"]),
        control("HIPAA-308a6", "Évaluation périodique et contrats d'associés",
                "164.308(a)(8), 164.314 — Administrative safeguards",
                "Une évaluation technique et non technique est réalisée périodiquement, et chaque "
                "associé commercial est couvert par un accord écrit imposant les mêmes "
                "obligations de sécurité.",
                4.0,
                ["Rapport d'évaluation périodique",
                 "Accords d'associé commercial signés",
                 "Registre des associés avec données traitées"],
                maps_to=["A.5.19", "A.5.36", "MA09-08-03"]),
        control("HIPAA-310a1", "Contrôles d'accès physiques aux installations",
                "164.310(a)(1) — Physical safeguards",
                "L'accès physique aux installations contenant des systèmes d'information est "
                "limité aux personnes autorisées, avec des procédures de validation, de "
                "maintenance et de contrôle des visiteurs.",
                3.5,
                ["Politique de contrôle d'accès physique",
                 "Journal des accès et registre des visiteurs",
                 "Procédure de maintenance des installations"],
                maps_to=["A.7.2", "A.7.6", "MA05-20-11"]),
        control("HIPAA-310d2", "Élimination des supports et réutilisation",
                "164.310(d)(2) — Physical safeguards",
                "Les supports contenant des informations de santé protégées sont effacés ou "
                "détruits avant réutilisation ou mise au rebut, et la méthode est documentée.",
                4.0,
                ["Procédure d'effacement ou de destruction",
                 "Certificat ou journal d'effacement"],
                maps_to=["A.8.10", "A.7.14", "MA09-08-07"]),
        control("HIPAA-312a1", "Contrôle d'accès logique et identification unique",
                "164.312(a)(1)-(2) — Technical safeguards",
                "Chaque utilisateur dispose d'un identifiant unique, l'accès est limité au strict "
                "nécessaire, et une procédure d'urgence permet l'accès en cas de sinistre. Les "
                "sessions sont fermées automatiquement.",
                4.5,
                ["Preuve d'identifiants uniques (pas de compte partagé)",
                 "Configuration de verrouillage de session",
                 "Procédure d'accès d'urgence"],
                maps_to=["A.5.16", "A.8.5", "MA05-20-11"]),
        control("HIPAA-312b", "Journalisation et audit des accès",
                "164.312(b) — Technical safeguards",
                "Les accès et modifications des informations de santé protégées sont journalisés, "
                "et les journaux sont revus régulièrement pour détecter un accès inapproprié.",
                4.0,
                ["Configuration de journalisation des accès aux dossiers",
                 "Preuve de revue périodique des journaux",
                 "Durée de conservation des journaux"],
                maps_to=["A.8.15", "A.8.16", "MA05-20-06"]),
        control("HIPAA-312c", "Intégrité des données",
                "164.312(c)(1) — Technical safeguards",
                "Des mécanismes protègent les informations de santé protégées contre la "
                "modification ou la destruction non autorisée, avec une capacité de détection de "
                "l'altération.",
                4.0,
                ["Mécanisme de contrôle d'intégrité",
                 "Preuve de détection d'altération"],
                maps_to=["A.8.15"]),
        control("HIPAA-312e", "Chiffrement en transit et au repos",
                "164.312(e)(1), 164.312(a)(2)(iv) — Technical safeguards",
                "Les informations de santé protégées sont chiffrées en transit sur les réseaux "
                "publics et au repos, avec une gestion documentée des clés.",
                4.5,
                ["Preuve de TLS en transit",
                 "Preuve de chiffrement au repos",
                 "Procédure de gestion des clés"],
                maps_to=["A.8.24", "MA09-08-06"]),
        control("HIPAA-404", "Notification de violation",
                "164.400-414 — Breach notification",
                "Une procédure de notification de violation existe : évaluation du risque, "
                "notification aux personnes concernées, à l'autorité fédérale et, le cas échéant, "
                "aux médias, dans les délais réglementaires.",
                4.5,
                ["Procédure de notification avec délais",
                 "Registre des incidents évalués",
                 "Modèle de notification"],
                maps_to=["A.5.5", "A.5.26", "MA05-20-07"]),
    ],
))

# ══════════════════════════════════════════════════════════════════════════
# US Data Privacy
# ══════════════════════════════════════════════════════════════════════════
results.append(emit(
    id="us-data-privacy",
    name="US Data Privacy — lois étatiques consolidées",
    version="2026 state patchwork",
    authority="États américains (CCPA/CPRA, VA, CO, CT, UT, TX, OR, …)",
    source_url="",
    description=(
        "Obligations communes aux principales lois étatiques américaines de protection des "
        "données, consolidées au niveau des obligations de fond plutôt que dupliquées par "
        "État. Couvre les droits des personnes concernées, les avis de confidentialité, les "
        "contrats avec les sous-traitants et les évaluations d'impact."
    ),
    disclaimer=(
        "Les lois étatiques diffèrent sur les seuils d'applicabilité, les délais et les "
        "définitions. Cette consolidation sert la préparation opérationnelle ; la "
        "qualification par État relève d'un conseil juridique."
    ),
    extra={"granularity": "obligation", "category": "privacy"},
    controls=[
        control("USDP-1", "Avis de confidentialité complet",
                "Obligation commune — Transparence",
                "Un avis de confidentialité accessible décrit les catégories de données "
                "collectées, les finalités, les destinataires, la durée de conservation et les "
                "droits des personnes, et il est mis à jour lors de tout changement de pratique.",
                3.5,
                ["Avis publié avec date de dernière mise à jour",
                 "Historique des versions de l'avis"],
                maps_to=["A.5.34", "MA09-08-08"]),
        control("USDP-2", "Droits d'accès, de suppression et de portabilité",
                "Obligation commune — Droits",
                "Les personnes peuvent demander l'accès, la correction, la suppression et une "
                "copie portable de leurs données, et les demandes sont traitées dans le délai "
                "légal avec une vérification d'identité proportionnée.",
                4.0,
                ["Procédure de traitement des demandes",
                 "Registre des demandes avec délais de réponse",
                 "Preuve de vérification d'identité"],
                maps_to=["A.5.34", "MA09-08-08"]),
        control("USDP-3", "Droit d'opposition à la vente et au ciblage publicitaire",
                "Obligation commune — Opt-out",
                "Un mécanisme permet de refuser la vente ou le partage de données à des fins de "
                "publicité comportementale, et le signal d'opposition du navigateur est respecté.",
                3.5,
                ["Mécanisme d'opt-out opérationnel",
                 "Preuve de respect du signal d'opposition navigateur",
                 "Lien de refus visible sur le site"],
                maps_to=["A.5.34", "MA09-08-08"]),
        control("USDP-4", "Minimisation et limitation de la finalité",
                "Obligation commune — Limitation",
                "La collecte est limitée aux données raisonnablement nécessaires à la finalité "
                "déclarée, et un usage ultérieur incompatible fait l'objet d'une nouvelle base "
                "légale documentée.",
                3.5,
                ["Cartographie collecte vers finalité",
                 "Justification par catégorie de données"],
                maps_to=["A.5.34", "MA09-08-12"]),
        control("USDP-5", "Contrats avec les sous-traitants",
                "Obligation commune — Tiers",
                "Chaque sous-traitant est lié par un contrat écrit qui limite son usage des "
                "données, impose des mesures de sécurité, prévoit l'assistance aux demandes de "
                "droits et autorise la vérification.",
                4.0,
                ["Contrats sous-traitants signés",
                 "Registre des sous-traitants avec données traitées",
                 "Clause d'assistance aux demandes de droits"],
                maps_to=["A.5.19", "MA09-08-03"]),
        control("USDP-6", "Évaluation d'impact des traitements à risque",
                "Obligation commune — DPIA",
                "Une évaluation d'impact est réalisée avant un traitement présentant un risque "
                "élevé (profilage, données sensibles, décision automatisée) et documente les "
                "mesures d'atténuation retenues.",
                4.0,
                ["Évaluations d'impact documentées",
                 "Critères de déclenchement d'une évaluation"],
                maps_to=["A.5.8", "MA09-08-12"]),
        control("USDP-7", "Sécurité et notification d'incident",
                "Obligation commune — Sécurité",
                "Des mesures techniques et organisationnelles proportionnées protègent les "
                "données, et une violation est notifiée aux personnes et à l'autorité compétente "
                "dans les délais prévus par chaque loi applicable.",
                4.0,
                ["Mesures de sécurité documentées",
                 "Procédure de notification avec délais par État",
                 "Registre des violations évaluées"],
                maps_to=["A.5.26", "A.8.24", "MA05-20-07"]),
        control("USDP-8", "Non-discrimination des personnes exerçant leurs droits",
                "Obligation commune — Protection",
                "Une personne qui exerce ses droits ne subit ni refus de service, ni tarification "
                "différente, ni dégradation de qualité, sauf exception expressément prévue par la "
                "loi.",
                2.5,
                ["Politique écrite de non-discrimination",
                 "Preuve de contrôle sur le parcours client"],
                maps_to=["MA09-08-08"]),
    ],
))

# ══════════════════════════════════════════════════════════════════════════
# Microsoft SSPA
# ══════════════════════════════════════════════════════════════════════════
results.append(emit(
    id="microsoft-sspa",
    name="Microsoft Supplier Security and Privacy Assurance (SSPA)",
    version="2024",
    authority="Microsoft Corporation — programme fournisseurs",
    source_url="",
    description=(
        "Exigences imposées par Microsoft à ses fournisseurs traitant des données "
        "personnelles ou confidentielles Microsoft. Couvre la gouvernance, la sécurité "
        "technique, la protection des données et la notification d'incident."
    ),
    disclaimer=(
        "Référentiel contractuel privé. Cette sélection reformule les exigences "
        "publiquement décrites ; le texte contractuel signé avec Microsoft prévaut."
    ),
    extra={"granularity": "requirement", "category": "privacy"},
    controls=[
        control("MSSPA-1", "Programme de sécurité documenté",
                "Gouvernance",
                "Un programme de sécurité de l'information documenté est en place, approuvé par "
                "la direction, avec des rôles définis et une revue périodique de son efficacité.",
                3.5,
                ["Politique de sécurité approuvée",
                 "Organigramme des responsabilités",
                 "Preuve de revue par la direction"],
                maps_to=["A.5.1", "A.5.4"]),
        control("MSSPA-2", "Contrôle d'accès et authentification",
                "Sécurité technique",
                "L'accès aux données Microsoft est limité au personnel autorisé, avec "
                "authentification multifacteur, comptes nominatifs et revue régulière des "
                "habilitations.",
                4.5,
                ["Configuration MFA",
                 "Preuve d'identifiants nominatifs",
                 "Revue périodique des habilitations"],
                maps_to=["A.8.2", "A.8.5", "MA05-20-11"]),
        control("MSSPA-3", "Chiffrement des données",
                "Sécurité technique",
                "Les données Microsoft sont chiffrées en transit et au repos, avec des "
                "algorithmes conformes et une gestion des clés documentée.",
                4.5,
                ["Preuve de TLS en transit",
                 "Preuve de chiffrement au repos",
                 "Procédure de rotation des clés"],
                maps_to=["A.8.24", "MA09-08-06"]),
        control("MSSPA-4", "Gestion des vulnérabilités et correctifs",
                "Sécurité technique",
                "Les vulnérabilités sont identifiées par des analyses régulières et corrigées "
                "selon des délais définis par criticité, avec suivi des exceptions.",
                4.0,
                ["Rapports d'analyse de vulnérabilités",
                 "Délais de remédiation par criticité",
                 "Registre des exceptions"],
                maps_to=["A.8.8", "MA05-20-02"]),
        control("MSSPA-5", "Journalisation et surveillance",
                "Sécurité technique",
                "Les accès et événements de sécurité sont journalisés et surveillés, avec des "
                "journaux protégés contre l'altération et une durée de conservation définie.",
                4.0,
                ["Sources de journaux inventoriées",
                 "Preuve de surveillance et d'alerte",
                 "Durée de conservation"],
                maps_to=["A.8.15", "A.8.16", "MA05-20-06"]),
        control("MSSPA-6", "Gestion des incidents et notification",
                "Protection des données",
                "Un incident de sécurité affectant des données Microsoft est notifié au contact "
                "contractuel dans les délais convenus, avec les informations nécessaires à "
                "l'évaluation de l'impact.",
                4.0,
                ["Procédure de notification avec délai contractuel",
                 "Modèle de notification d'incident",
                 "Registre des incidents notifiés"],
                maps_to=["A.5.26", "MA05-20-07"]),
        control("MSSPA-7", "Transferts et localisation des données",
                "Protection des données",
                "Les transferts de données Microsoft hors de la région convenue sont encadrés et "
                "documentés, avec une base de transfert identifiée.",
                3.5,
                ["Cartographie des flux de données",
                 "Base de transfert documentée"],
                maps_to=["A.5.14", "MA09-08-05"]),
        control("MSSPA-8", "Restitution et suppression en fin de contrat",
                "Protection des données",
                "À la fin du contrat, les données Microsoft sont restituées puis supprimées de "
                "manière prouvable dans un délai défini, y compris les copies de sauvegarde.",
                4.0,
                ["Procédure de restitution et de suppression",
                 "Certificat de suppression",
                 "Couverture des sauvegardes"],
                maps_to=["A.8.10", "MA09-08-07"]),
        control("MSSPA-9", "Sous-traitance ultérieure contrôlée",
                "Protection des données",
                "Le recours à un sous-traitant ultérieur pour traiter des données Microsoft est "
                "autorisé par écrit, notifié, et soumis aux mêmes obligations.",
                3.5,
                ["Liste des sous-traitants ultérieurs",
                 "Preuve de notification et d'autorisation"],
                maps_to=["A.5.19", "MA09-08-04"]),
        control("MSSPA-10", "Attestation indépendante et vérification",
                "Gouvernance",
                "L'organisation fournit une attestation indépendante couvrant les services "
                "concernés, ou permet une vérification sur site selon les modalités "
                "contractuelles.",
                3.5,
                ["Rapport d'attestation indépendant à jour",
                 "Périmètre de l'attestation couvrant les services concernés"],
                maps_to=["A.5.35"]),
    ],
))

# ---------------------------------------------------------------- validate
for r in results:
    fname = r["id"] + ".yaml"
    print(f"{r['id']:22} {r['controls']:>3} controls  written={r['written']}")

sys.exit(report(results))
