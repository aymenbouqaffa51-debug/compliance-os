"""Batch 3 — Government, financial, and remaining frameworks.

Two things are handled carefully here:

1. **FedRAMP** and **FedRAMP 20x** are separate files because they are separate
   authorization paths with different artefacts, not one programme under two names.
2. **Custom frameworks** is not a preset control list at all. It is modelled as a
   framework with an explicit `custom: true` flag and zero shipped controls: the
   customer's imported controls live in their tenant data, not in this package.
   Shipping invented "custom" controls would be the one genuinely indefensible
   thing in this catalogue.
"""

from __future__ import annotations

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from _framework_authoring import control, emit, report  # noqa: E402

results: list[dict] = []

_COMMON = dict(
    applicability="conditional",
    condition="is_public_entity or sector == 'government'",
    guidance="Applicable aux entités poursuivant une autorisation ou un marché public. "
             "Inactif pour un prestataire privé qui ne vise pas ce marché.",
)

# ══════════════════════════════════════════════════════════════════════════
# FedRAMP Rev 5
# ══════════════════════════════════════════════════════════════════════════
results.append(emit(
    id="fedramp",
    name="FedRAMP Rev 5 — autorisation fédérale",
    version="Rev 5",
    authority="FedRAMP — General Services Administration",
    source_url="",
    description=(
        "Exigences d'autorisation pour les fournisseurs de services cloud traitant des "
        "données fédérales américaines, fondées sur NIST 800-53. La sélection couvre les "
        "familles de contrôles et les artefacts d'autorisation (SSP, SAR, POA&M, "
        "plan de continuité)."
    ),
    disclaimer=(
        "L'autorisation est délivrée par une agence ou le programme FedRAMP après "
        "évaluation par un évaluateur tiers accrédité. Ce fichier reformule les exigences "
        "documentaires et les familles de contrôles pour la préparation."
    ),
    extra={
        "granularity": "control-family",
        "category": "government",
        "coverage_note": "Familles de contrôles NIST 800-53 modérées et artefacts "
                        "d'autorisation. Le catalogue 800-53 complet n'est pas reproduit ici.",
    },
    controls=[
        control("FR-AC", "Contrôle d'accès", "AC — Access Control",
                "L'accès au système fédéral est limité aux utilisateurs autorisés, selon le "
                "moindre privilège, avec des comptes nominatifs, une revue périodique et une "
                "séparation des rôles documentée dans le SSP.",
                5.0,
                ["Section AC du SSP",
                 "Matrice des rôles et autorisations",
                 "Preuve de revue périodique des accès"],
                maps_to=["A.5.15", "A.8.2", "MA05-20-11"]),
        control("FR-AU", "Audit et responsabilité", "AU — Audit and Accountability",
                "Les événements du système sont journalisés, protégés, revus et conservés "
                "selon la politique fédérale, avec une capacité de corrélation et de "
                "production de rapports d'audit.",
                4.5,
                ["Section AU du SSP",
                 "Politique de journalisation avec durée de conservation",
                 "Preuve de revue des journaux"],
                maps_to=["A.8.15", "A.8.16", "MA05-20-06"]),
        control("FR-CM", "Gestion de la configuration", "CM — Configuration Management",
                "Les configurations de référence sont établies, appliquées et contrôlées, "
                "avec une gestion formelle des changements et un inventaire des composants.",
                4.5,
                ["Configurations de référence approuvées",
                 "Procédure de changement",
                 "Inventaire des composants"],
                maps_to=["A.8.9", "A.8.32"]),
        control("FR-CP", "Planification de contingence", "CP — Contingency Planning",
                "Un plan de contingence est documenté, testé annuellement et maintenu, avec "
                "des objectifs de reprise, une capacité de basculement et une restauration "
                "prouvée.",
                5.0,
                ["Plan de contingence approuvé",
                 "Preuve de test annuel",
                 "Objectifs RTO/RPO documentés"],
                maps_to=["A.5.29", "A.5.30", "A.8.13", "MA05-20-08"]),
        control("FR-IA", "Identification et authentification", "IA — Identification",
                "Les utilisateurs et dispositifs sont identifiés de manière unique et "
                "authentifiés selon le niveau d'assurance requis par le système.",
                5.0,
                ["Section IA du SSP",
                 "Configuration MFA",
                 "Correspondance avec le niveau d'assurance requis"],
                maps_to=["A.8.5", "A.5.16", "MA05-20-11"]),
        control("FR-IR", "Réponse aux incidents", "IR — Incident Response",
                "Un plan de réponse aux incidents est en place, exercé, et intégré au centre "
                "de coordination fédéral avec des délais de notification définis.",
                5.0,
                ["Plan de réponse aux incidents",
                 "Preuve d'exercice",
                 "Procédure de notification fédérale"],
                maps_to=["A.5.26", "MA05-20-07"]),
        control("FR-RA", "Évaluation des risques", "RA — Risk Assessment",
                "Les risques sont évalués périodiquement et à chaque changement significatif, "
                "avec une analyse de vulnérabilités et une revue des risques documentée.",
                4.5,
                ["Analyse de risque documentée",
                 "Rapport d'analyse de vulnérabilités",
                 "Preuve de revue après changement majeur"],
                maps_to=["A.5.8", "A.8.8", "MA05-20-02"]),
        control("FR-SA", "Acquisition de systèmes et services", "SA — System Acquisition",
                "Les exigences de sécurité sont intégrées au cycle d'acquisition, avec "
                "évaluation des composants tiers et contrôle de la chaîne "
                "d'approvisionnement.",
                4.0,
                ["Exigences de sécurité contractuelles",
                 "Évaluation des composants tiers",
                 "Politique de chaîne d'approvisionnement"],
                maps_to=["A.5.19", "A.8.25"]),
        control("FR-SC", "Protection des communications", "SC — Communications Protection",
                "Les communications sont chiffrées et les frontières du système sont "
                "explicitement définies et protégées, avec une séparation des réseaux "
                "documentée.",
                5.0,
                ["Schéma des frontières du système",
                 "Preuve de chiffrement en transit",
                 "Configuration des contrôles de frontière"],
                maps_to=["A.8.20", "A.8.24", "MA05-20-12"]),
        control("FR-SI", "Intégrité du système et de l'information", "SI — System Integrity",
                "La détection et la correction des vulnérabilités sont continues, avec une "
                "protection contre les malwares et une gestion des alertes de sécurité.",
                5.0,
                ["Preuve de scan continu de vulnérabilités",
                 "Délais de correction par criticité",
                 "Configuration de protection anti-malware"],
                maps_to=["A.8.8", "A.8.7", "MA05-20-02"]),
        control("FR-DOC", "Artefacts d'autorisation",
                "Programme — Documentation",
                "Le paquet d'autorisation est complet et à jour : plan de sécurité du système, "
                "évaluation de sécurité, plan d'action et jalons, et inventaire des "
                "contrôles hérités.",
                4.5,
                ["SSP à jour",
                 "SAR de l'évaluateur tiers",
                 "POA&M avec échéances"],
                maps_to=["A.5.36"], **_COMMON),
    ],
))

# ══════════════════════════════════════════════════════════════════════════
# FedRAMP 20x
# ══════════════════════════════════════════════════════════════════════════
results.append(emit(
    id="fedramp-20x",
    name="FedRAMP 20x — autorisation automatisée",
    version="20x",
    authority="FedRAMP — General Services Administration",
    source_url="",
    description=(
        "Voie d'autorisation automatisée de FedRAMP, fondée sur la validation continue par "
        "code et la télémétrie machine plutôt que sur un paquet documentaire annuel. "
        "La sélection couvre les exigences de machine-readability et de validation "
        "continue propres à ce programme."
    ),
    disclaimer=(
        "Programme en évolution. Ce fichier reformule les principes publiés ; les "
        "exigences définitives de l'autorisation relèvent du programme FedRAMP."
    ),
    extra={
        "granularity": "requirement",
        "category": "government",
        "coverage_note": "Exigences de validation continue et d'automatisation. Les "
                        "contrôles NIST 800-53 sous-jacents restent référencés via FedRAMP Rev 5.",
    },
    controls=[
        control("F20-KSI-1", "Indicateurs clés de sécurité fournis par machine",
                "KSI — Key Security Indicators",
                "Les indicateurs de sécurité sont produits et exposés sous forme lisible par "
                "machine, avec une fraîcheur de données définie et une source traçable pour "
                "chaque valeur.",
                5.0,
                ["Spécification de l'export des KSI",
                 "Preuve de fraîcheur et de traçabilité des données"],
                maps_to=["A.8.16"], **_COMMON),
        control("F20-CONT", "Validation continue par télémétrie",
                "Continuous validation",
                "La conformité est validée en continu par télémétrie automatisée plutôt que "
                "par une collecte manuelle annuelle, avec des contrôles rejoués à intervalle "
                "défini et des écarts détectés automatiquement.",
                5.0,
                ["Pipeline de validation continue",
                 "Historique des résultats par contrôle",
                 "Alerte sur dérive"],
                maps_to=["A.8.16", "A.8.9"], **_COMMON),
        control("F20-EVID", "Preuves exploitables par machine",
                "Evidence automation",
                "Chaque contrôle produit une preuve structurée et exploitable automatiquement, "
                "sans intervention humaine dans la collecte, et la preuve est versionnée avec "
                "le contrôle qu'elle couvre.",
                4.5,
                ["Schéma de preuve structuré",
                 "Preuve de collecte automatique",
                 "Lien versionné preuve vers contrôle"],
                maps_to=["A.5.36"], **_COMMON),
        control("F20-REM", "Remédiation suivie jusqu'à la fermeture",
                "POA&M automation",
                "Les écarts génèrent automatiquement une entrée de plan d'action avec "
                "responsable et échéance, et la fermeture n'est acceptée qu'après une "
                "nouvelle validation automatisée réussie.",
                4.5,
                ["Plan d'action généré automatiquement",
                 "Preuve de re-validation avant fermeture"],
                maps_to=["A.8.8"], **_COMMON),
        control("F20-DOC", "Documentation minimale et à jour",
                "Documentation as code",
                "La documentation d'autorisation est maintenue en configuration versionnée et "
                "reste synchronisée avec l'état réel du système, avec une revue déclenchée "
                "par tout changement d'architecture.",
                4.0,
                ["Dépôt de documentation versionné",
                 "Preuve de synchronisation avec l'état du système"],
                maps_to=["A.5.37"], **_COMMON),
    ],
))

# ══════════════════════════════════════════════════════════════════════════
# CMMC 2.0
# ══════════════════════════════════════════════════════════════════════════
results.append(emit(
    id="cmmc-2.0",
    name="CMMC 2.0 — Cybersecurity Maturity Model Certification",
    version="2.0",
    authority="U.S. Department of Defense",
    source_url="",
    description=(
        "Modèle de certification en trois niveaux pour les contractants du Department of "
        "Defense traitant des informations contrôlées non classifiées. La sélection couvre "
        "les pratiques des niveaux 1 et 2, alignées sur NIST 800-171."
    ),
    disclaimer=(
        "La certification est délivrée par un organisme d'évaluation accrédité. Ce fichier "
        "reformule les pratiques pour la préparation et ne reproduit pas le texte du modèle."
    ),
    extra={
        "granularity": "practice-domain",
        "category": "government",
        "coverage_note": "Domaines de pratiques des niveaux 1 et 2. Les 110 pratiques du "
                        "niveau 2 ne sont pas individualisées dans ce jeu.",
    },
    controls=[
        control("CMMC-AC", "Contrôle d'accès", "AC — Access Control",
                "L'accès aux informations contrôlées non classifiées est limité aux "
                "utilisateurs autorisés, avec comptes nominatifs, moindre privilège et "
                "revue périodique documentée.",
                4.5,
                ["Matrice des accès",
                 "Preuve de revue des habilitations",
                 "Preuve de retrait au départ"],
                maps_to=["A.5.15", "A.8.2", "MA05-20-11"], **_COMMON),
        control("CMMC-AU", "Audit et responsabilité", "AU — Audit",
                "Les événements sont journalisés et revus, avec une capacité d'identifier "
                "qui a fait quoi et quand sur les systèmes traitant des informations "
                "contrôlées.",
                4.0,
                ["Configuration de journalisation",
                 "Preuve de revue des journaux",
                 "Durée de conservation"],
                maps_to=["A.8.15", "A.8.16", "MA05-20-06"], **_COMMON),
        control("CMMC-CM", "Gestion de la configuration", "CM — Configuration",
                "Les configurations de référence sont établies et appliquées, avec un "
                "contrôle formel des changements et un inventaire à jour.",
                4.0,
                ["Configurations de référence",
                 "Procédure de changement",
                 "Inventaire des composants"],
                maps_to=["A.8.9", "A.8.32"], **_COMMON),
        control("CMMC-IA", "Identification et authentification", "IA — Identification",
                "Les utilisateurs sont identifiés de manière unique et authentifiés, avec une "
                "authentification multifacteur pour les accès privilégiés et distants.",
                4.5,
                ["Configuration MFA",
                 "Preuve d'identifiants nominatifs"],
                maps_to=["A.8.5", "A.5.16", "MA05-20-11"], **_COMMON),
        control("CMMC-IR", "Réponse aux incidents", "IR — Incident Response",
                "Un plan de réponse aux incidents est en place, exercé, et couvre la "
                "notification au DoD pour les incidents affectant des informations "
                "contrôlées.",
                4.5,
                ["Plan de réponse aux incidents",
                 "Procédure de notification DoD",
                 "Preuve d'exercice"],
                maps_to=["A.5.26", "MA05-20-07"], **_COMMON),
        control("CMMC-SC", "Protection des communications", "SC — Communications",
                "Les informations contrôlées sont chiffrées en transit et au repos, et les "
                "frontières réseau sont définies et protégées.",
                4.5,
                ["Preuve de chiffrement en transit et au repos",
                 "Schéma des frontières réseau"],
                maps_to=["A.8.20", "A.8.24", "MA05-20-12"], **_COMMON),
        control("CMMC-SI", "Intégrité du système et de l'information", "SI — Integrity",
                "Les vulnérabilités sont identifiées et corrigées, avec une protection "
                "anti-malware et une gestion des alertes de sécurité.",
                4.5,
                ["Rapports de scan de vulnérabilités",
                 "Délais de correction",
                 "Configuration anti-malware"],
                maps_to=["A.8.8", "A.8.7", "MA05-20-02"], **_COMMON),
        control("CMMC-GOV", "Gouvernance et plan d'évaluation",
                "Programme — Gouvernance",
                "Un plan d'évaluation documente le périmètre, les pratiques appliquées et les "
                "responsabilités, et il est revu à chaque changement significatif du "
                "périmètre contractuel.",
                4.0,
                ["Plan d'évaluation documenté",
                 "Preuve de revue après changement de périmètre"],
                maps_to=["A.5.36"], **_COMMON),
    ],
))

# ══════════════════════════════════════════════════════════════════════════
# NIST SP 800-53 Rev 5 (curated families)
# ══════════════════════════════════════════════════════════════════════════
results.append(emit(
    id="nist-800-53",
    name="NIST SP 800-53 Rev 5 — catalogue de contrôles",
    version="Rev 5",
    authority="NIST — National Institute of Standards and Technology",
    source_url="",
    description=(
        "Catalogue de référence des contrôles de sécurité et de confidentialité pour les "
        "systèmes fédéraux américains, organisé en vingt familles. La sélection couvre les "
        "familles techniques et organisationnelles les plus fréquemment exigées dans un "
        "marché public."
    ),
    disclaimer=(
        "Le catalogue complet comporte plus d'un millier de contrôles. Ce fichier couvre "
        "les familles, pas chaque contrôle ni chaque amélioration. Il ne reproduit pas le "
        "texte du NIST."
    ),
    extra={
        "granularity": "control-family",
        "category": "government",
        "coverage_note": "12 familles sur 20, choisies pour leur recouvrement avec un "
                        "programme ISO 27001 ou SOC 2 existant. Le catalogue 800-53 "
                        "complet reste la référence pour une autorisation fédérale.",
    },
    controls=[
        control("N53-AC", "Contrôle d'accès", "AC",
                "L'accès est limité selon le moindre privilège, avec des comptes nominatifs, "
                "des rôles documentés et une revue périodique des autorisations.",
                4.5,
                ["Matrice des autorisations",
                 "Preuve de revue périodique"],
                maps_to=["A.5.15", "A.8.2", "MA05-20-11"], **_COMMON),
        control("N53-AT", "Formation et sensibilisation", "AT",
                "Le personnel est formé à ses responsabilités de sécurité avant l'accès et "
                "à intervalle défini, avec une traçabilité de la réalisation.",
                3.0,
                ["Programme de formation",
                 "Registre de complétion"],
                maps_to=["A.6.3"], **_COMMON),
        control("N53-AU", "Audit et responsabilité", "AU",
                "Les événements sont journalisés, protégés et revus, avec une capacité de "
                "reconstituer une séquence d'actions sur le système.",
                4.5,
                ["Politique de journalisation",
                 "Preuve de revue",
                 "Durée de conservation"],
                maps_to=["A.8.15", "A.8.16", "MA05-20-06"], **_COMMON),
        control("N53-CA", "Évaluation, autorisation et surveillance", "CA",
                "Les contrôles sont évalués périodiquement, les autorisations d'exploitation "
                "sont documentées et la posture est surveillée en continu.",
                4.0,
                ["Évaluation de contrôle documentée",
                 "Autorisation d'exploitation",
                 "Preuve de surveillance continue"],
                maps_to=["A.5.35", "A.5.36"], **_COMMON),
        control("N53-CM", "Gestion de la configuration", "CM",
                "Les configurations de référence sont établies, appliquées et contrôlées, "
                "avec un inventaire des composants et une gestion des changements.",
                4.0,
                ["Configurations de référence",
                 "Inventaire des composants",
                 "Procédure de changement"],
                maps_to=["A.8.9", "A.8.32"], **_COMMON),
        control("N53-CP", "Planification de contingence", "CP",
                "Un plan de contingence est documenté, testé et maintenu, avec des objectifs "
                "de reprise et une capacité de restauration prouvée.",
                4.5,
                ["Plan de contingence",
                 "Preuve de test",
                 "Objectifs RTO/RPO"],
                maps_to=["A.5.29", "A.5.30", "A.8.13"], **_COMMON),
        control("N53-IA", "Identification et authentification", "IA",
                "Les utilisateurs et dispositifs sont identifiés et authentifiés selon le "
                "niveau d'assurance requis, avec gestion des identifiants et des secrets.",
                4.5,
                ["Configuration MFA",
                 "Politique de gestion des secrets"],
                maps_to=["A.8.5", "A.5.17", "MA05-20-11"], **_COMMON),
        control("N53-IR", "Réponse aux incidents", "IR",
                "Les incidents sont détectés, traités et documentés selon un plan exercé, "
                "avec notification aux parties prenantes requises.",
                4.5,
                ["Plan de réponse aux incidents",
                 "Preuve d'exercice",
                 "Registre d'incidents"],
                maps_to=["A.5.26", "MA05-20-07"], **_COMMON),
        control("N53-RA", "Évaluation des risques", "RA",
                "Les risques sont identifiés, évalués et documentés périodiquement et lors de "
                "changement significatif, avec un plan de traitement.",
                4.0,
                ["Analyse de risque",
                 "Plan de traitement des risques"],
                maps_to=["A.5.8", "MA05-20-02"], **_COMMON),
        control("N53-SA", "Acquisition de systèmes et services", "SA",
                "Les exigences de sécurité sont intégrées à l'acquisition et au développement, "
                "avec évaluation des composants tiers.",
                4.0,
                ["Exigences de sécurité contractuelles",
                 "Évaluation des composants tiers"],
                maps_to=["A.5.19", "A.8.25"], **_COMMON),
        control("N53-SC", "Protection des communications", "SC",
                "Les communications sont protégées par chiffrement et les frontières du "
                "système sont définies et contrôlées.",
                4.5,
                ["Schéma des frontières",
                 "Preuve de chiffrement"],
                maps_to=["A.8.20", "A.8.24", "MA05-20-12"], **_COMMON),
        control("N53-SI", "Intégrité du système et de l'information", "SI",
                "L'intégrité des systèmes et des données est protégée, avec détection et "
                "correction des vulnérabilités et des altérations.",
                4.5,
                ["Rapports de scan",
                 "Délais de correction",
                 "Mécanisme de contrôle d'intégrité"],
                maps_to=["A.8.8", "A.8.15"], **_COMMON),
    ],
))

# ══════════════════════════════════════════════════════════════════════════
# NIST SP 800-171
# ══════════════════════════════════════════════════════════════════════════
results.append(emit(
    id="nist-800-171",
    name="NIST SP 800-171 Rev 3 — informations contrôlées non classifiées",
    version="Rev 3",
    authority="NIST — National Institute of Standards and Technology",
    source_url="",
    description=(
        "Exigences de protection des informations contrôlées non classifiées détenues ou "
        "traitées par des contractants non fédéraux, en quatorze familles d'exigences. "
        "Assise technique de la certification CMMC niveau 2."
    ),
    disclaimer=(
        "Ce fichier couvre les quatorze familles d'exigences, pas les 110 exigences "
        "individuelles. Il ne reproduit pas le texte du NIST."
    ),
    extra={
        "granularity": "requirement-family",
        "category": "government",
        "coverage_note": "14 familles sur 14. Les exigences individuelles restent "
                        "référencées par leur identifiant NIST dans un plan d'évaluation.",
    },
    controls=[
        control("N171-AC", "Contrôle d'accès", "3.1 Access Control",
                "L'accès aux informations contrôlées est limité aux personnes autorisées "
                "selon le moindre privilège, avec comptes nominatifs et révocation au départ.",
                4.5,
                ["Matrice des accès",
                 "Preuve de revue",
                 "Preuve de révocation au départ"],
                maps_to=["A.5.15", "A.8.2", "MA05-20-11"], **_COMMON),
        control("N171-AU", "Audit et responsabilité", "3.3 Audit and Accountability",
                "Les événements sont journalisés, protégés et revus, avec une capacité de "
                "reconstituer les accès aux informations contrôlées.",
                4.0,
                ["Politique de journalisation",
                 "Preuve de revue",
                 "Durée de conservation"],
                maps_to=["A.8.15", "A.8.16", "MA05-20-06"], **_COMMON),
        control("N171-CM", "Gestion de la configuration", "3.4 Configuration Management",
                "Les configurations de référence sont établies et appliquées, avec un "
                "contrôle des changements et un inventaire à jour.",
                4.0,
                ["Configurations de référence",
                 "Procédure de changement",
                 "Inventaire"],
                maps_to=["A.8.9", "A.8.32"], **_COMMON),
        control("N171-IA", "Identification et authentification", "3.5 Identification",
                "Les utilisateurs sont identifiés de manière unique et authentifiés, avec "
                "MFA pour les accès privilégiés et distants.",
                4.5,
                ["Configuration MFA",
                 "Preuve d'identifiants nominatifs"],
                maps_to=["A.8.5", "A.5.16", "MA05-20-11"], **_COMMON),
        control("N171-IR", "Réponse aux incidents", "3.6 Incident Response",
                "Les incidents sont détectés, traités et rapportés selon un plan exercé, avec "
                "une capacité de reporting au client fédéral.",
                4.0,
                ["Plan de réponse aux incidents",
                 "Preuve d'exercice",
                 "Procédure de reporting"],
                maps_to=["A.5.26", "MA05-20-07"], **_COMMON),
        control("N171-PS", "Sécurité du personnel", "3.9 Personnel Security",
                "Les accès sont filtrés avant l'embauche et révoqués au départ, avec des "
                "obligations de confidentialité formalisées.",
                3.0,
                ["Clause de confidentialité",
                 "Checklist de sortie"],
                maps_to=["A.6.1", "A.6.2", "A.6.5"], **_COMMON),
        control("N171-SC", "Protection des communications", "3.13 Communications",
                "Les informations contrôlées sont chiffrées en transit et au repos, et les "
                "frontières réseau sont protégées.",
                4.5,
                ["Preuve de chiffrement",
                 "Schéma des frontières"],
                maps_to=["A.8.20", "A.8.24", "MA05-20-12"], **_COMMON),
        control("N171-SI", "Intégrité du système et de l'information", "3.14 Integrity",
                "Les vulnérabilités sont identifiées et corrigées, avec protection "
                "anti-malware et détection des altérations.",
                4.5,
                ["Rapports de scan",
                 "Délais de correction",
                 "Configuration anti-malware"],
                maps_to=["A.8.8", "A.8.7"], **_COMMON),
    ],
))

# ══════════════════════════════════════════════════════════════════════════
# CJIS Security Policy
# ══════════════════════════════════════════════════════════════════════════
results.append(emit(
    id="cjis",
    name="CJIS Security Policy — données judiciaires",
    version="6.0",
    authority="FBI — Criminal Justice Information Services",
    source_url="",
    description=(
        "Exigences de sécurité pour les entités accédant aux informations judiciaires "
        "américaines, organisées en domaines d'accès, de personnel et d'audit. La sélection "
        "couvre les domaines applicables à un fournisseur technologique sous contrat."
    ),
    disclaimer=(
        "Le respect de la politique est évalué par un auditeur agréé CJIS. Ce fichier "
        "reformule les domaines pour la préparation."
    ),
    extra={
        "granularity": "policy-area",
        "category": "government",
        "coverage_note": "Domaines de politique applicables aux fournisseurs. Les cordes "
                        "techniques et les dispositions de sécurité fédérale ne sont pas "
                        "individualisées.",
    },
    controls=[
        control("CJIS-AC", "Contrôle d'accès aux données judiciaires",
                "AC — Access Control",
                "L'accès aux informations judiciaires est limité aux personnes dont la "
                "fonction l'exige, avec comptes nominatifs, authentification renforcée et "
                "revue des habilitations.",
                5.0,
                ["Matrice des accès par fonction",
                 "Preuve d'authentification renforcée",
                 "Preuve de revue des habilitations"],
                maps_to=["A.5.15", "A.8.2", "MA05-20-11"], **_COMMON),
        control("CJIS-AU", "Audit et journalisation",
                "AU — Audit Logging",
                "Les accès et modifications des informations judiciaires sont journalisés, "
                "protégés et revus, avec une durée de conservation d'au moins un an.",
                4.5,
                ["Configuration de journalisation",
                 "Preuve de conservation 12 mois",
                 "Preuve de revue"],
                maps_to=["A.8.15", "A.8.16", "MA05-20-06"], **_COMMON),
        control("CJIS-PER", "Filtrage du personnel",
                "PS — Personnel Security",
                "Le personnel autorisé fait l'objet d'un filtrage avant l'affectation et ses "
                "accès sont revus à intervalle défini.",
                4.5,
                ["Procédure de filtrage",
                 "Registre des filtrages effectués",
                 "Preuve de revue des accès"],
                maps_to=["A.6.1", "A.6.2"], **_COMMON),
        control("CJIS-INC", "Gestion des incidents",
                "IR — Incident Response",
                "Un incident impliquant des informations judiciaires est détecté, contenu et "
                "notifié à l'autorité compétente dans les délais définis.",
                4.5,
                ["Plan de réponse aux incidents",
                 "Procédure de notification",
                 "Registre des incidents"],
                maps_to=["A.5.26", "MA05-20-07"], **_COMMON),
        control("CJIS-CRYPTO", "Chiffrement et échange de données",
                "SC — Data Exchange",
                "Les informations judiciaires sont chiffrées en transit et au repos avec des "
                "algorithmes conformes, y compris pour les supports nomades.",
                5.0,
                ["Preuve de chiffrement en transit et au repos",
                 "Configuration de chiffrement des supports nomades"],
                maps_to=["A.8.24", "A.7.9", "MA09-08-06"], **_COMMON),
        control("CJIS-DEV", "Sécurité du développement et configuration",
                "CM — Configuration",
                "Les systèmes sont durcis et les changements contrôlés, avec des exigences de "
                "sécurité intégrées au développement.",
                4.0,
                ["Configuration durcie de référence",
                 "Procédure de changement",
                 "Exigences de sécurité applicative"],
                maps_to=["A.8.9", "A.8.25", "A.8.32"], **_COMMON),
        control("CJIS-BCP", "Continuité d'activité",
                "CP — Contingency Planning",
                "Un plan de continuité couvre les systèmes traitant des informations "
                "judiciaires, avec des objectifs de reprise testés.",
                4.0,
                ["Plan de continuité",
                 "Preuve de test",
                 "Objectifs RTO/RPO"],
                maps_to=["A.5.29", "A.5.30"], **_COMMON),
        control("CJIS-TRAIN", "Formation à la sécurité",
                "AT — Training",
                "Le personnel autorisé reçoit une formation spécifique aux données "
                "judiciaires avant l'accès et la renouvelle périodiquement.",
                3.0,
                ["Programme de formation CJIS",
                 "Registre de complétion"],
                maps_to=["A.6.3"], **_COMMON),
    ],
))

# ------------------------------------------------------------------ validate
sys.exit(report(results))
