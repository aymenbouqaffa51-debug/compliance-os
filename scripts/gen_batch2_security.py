"""Batch 2 — Security frameworks: EU, UK, US federal, Australian, German.

Granularity honesty is the theme here. NIST 800-53 alone has ~1,000 controls at
control level; shipping 40 and calling it "NIST 800-53" would be a lie an auditor
catches in one question. So each file declares `granularity` and, where the set is
a curated subset, `coverage_note` states plainly what the subset is. A program can
then say "we track the 800-53 families that map to our ISO scope" and be right,
instead of claiming full coverage and being wrong.
"""

from __future__ import annotations

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from _framework_authoring import control, emit, report  # noqa: E402

results: list[dict] = []

# ══════════════════════════════════════════════════════════════════════════
# HITRUST CSF — e1 / i1 / r2 assessment tiers
# ══════════════════════════════════════════════════════════════════════════
results.append(emit(
    id="hitrust-csf",
    name="HITRUST CSF — e1, i1, r2",
    version="11.0",
    authority="HITRUST Alliance",
    source_url="",
    description=(
        "Cadre certifiable de sécurité des informations de santé, organisé en dix domaines "
        "d'exigences. La sélection couvre les domaines communs aux trois niveaux "
        "d'évaluation (e1 essentiel, i1 implémenté, r2 axé sur le risque) pour une "
        "organisation technologique traitant des données de santé."
    ),
    disclaimer=(
        "HITRUST délivre une certification via des évaluateurs agréés. Ce fichier "
        "reformule les domaines d'exigences pour la préparation ; il ne remplace pas "
        "l'évaluation officielle ni ne reproduit le texte du cadre."
    ),
    extra={
        "granularity": "domain",
        "category": "security",
        "coverage_note": "Dix domaines d'exigences, sélection opérationnelle. HITRUST "
                         "publie des centaines d'exigences au niveau control ; ce jeu "
                         "couvre les domaines, pas chaque exigence.",
    },
    controls=[
        control("HIT-01", "Programme de sécurité de l'information",
                "01 Information Security Management",
                "Un programme de sécurité est établi avec une politique approuvée, des "
                "responsabilités attribuées, un comité de sécurité actif et une revue "
                "périodique de l'efficacité du programme.",
                4.0,
                ["Politique de sécurité approuvée et datée",
                 "Composition et comptes rendus du comité sécurité",
                 "Rapport de revue annuelle du programme"],
                maps_to=["A.5.1", "A.5.4"]),
        control("HIT-02", "Gestion des accès",
                "02 Access Control",
                "L'accès aux informations est autorisé selon le besoin métier, avec "
                "identification unique, moindre privilège, revue périodique et retrait "
                "effectif au départ.",
                4.5,
                ["Matrice des rôles et droits",
                 "Preuve de revue périodique des accès",
                 "Preuve de retrait au départ"],
                maps_to=["A.5.15", "A.5.18", "A.8.2", "MA05-20-11"]),
        control("HIT-03", "Ressources humaines et sécurité",
                "03 Human Resources Security",
                "Les obligations de sécurité sont formalisées avant l'embauche, le personnel "
                "est sensibilisé, et les accès sont révoqués puis les obligations rappelées "
                "au départ.",
                3.0,
                ["Clause de confidentialité signée",
                 "Registre de sensibilisation",
                 "Checklist de sortie complétée"],
                maps_to=["A.6.2", "A.6.3", "A.6.5"]),
        control("HIT-04", "Gestion des actifs",
                "04 Asset Management",
                "Les actifs informationnels sont inventoriés, classifiés et associés à un "
                "propriétaire, avec des règles d'usage acceptable et de restitution.",
                3.5,
                ["Inventaire des actifs avec propriétaire",
                 "Schéma de classification appliqué",
                 "Politique d'usage acceptable signée"],
                maps_to=["A.5.9", "A.5.12", "MA05-20-03"]),
        control("HIT-05", "Sécurité physique et environnementale",
                "05 Physical and Environmental Security",
                "Les zones sensibles sont protégées par un contrôle d'accès physique tracé, "
                "et les équipements sont protégés contre les menaces environnementales.",
                3.5,
                ["Plan des zones sécurisées",
                 "Journal des accès physiques",
                 "Preuve de protection environnementale"],
                maps_to=["A.7.2", "A.7.4", "A.7.5"]),
        control("HIT-06", "Sécurité des opérations",
                "06 Operations Management",
                "Les opérations sont documentées et contrôlées : séparation des "
                "environnements, gestion des changements, sauvegardes testées et protection "
                "contre les malwares.",
                4.0,
                ["Procédures d'exploitation",
                 "Preuve de test de restauration",
                 "Procédure de changement avec approbations"],
                maps_to=["A.8.13", "A.8.32", "MA05-20-08"]),
        control("HIT-07", "Sécurité des communications",
                "07 Communications and Operations",
                "Les réseaux sont segmentés et protégés, les échanges avec l'extérieur sont "
                "chiffrés, et les informations en transit ne peuvent être interceptées ni "
                "altérées.",
                4.0,
                ["Schéma de segmentation réseau",
                 "Preuve de TLS sur les flux externes",
                 "Configuration des pare-feux"],
                maps_to=["A.8.20", "A.8.24", "MA05-20-12"]),
        control("HIT-08", "Acquisition et développement de systèmes",
                "08 Systems Acquisition",
                "Les exigences de sécurité sont intégrées dès l'acquisition et tout au long "
                "du cycle de développement, avec revue de code et tests de sécurité avant "
                "mise en production.",
                4.0,
                ["Exigences de sécurité dans les projets",
                 "Rapports de tests de sécurité",
                 "Guide de développement sécurisé"],
                maps_to=["A.8.25", "A.8.29", "MA05-20-05"]),
        control("HIT-09", "Gestion des incidents",
                "09 Incident Management",
                "Les incidents sont détectés, qualifiés, traités et documentés selon une "
                "procédure testée, avec information des parties prenantes et retour "
                "d'expérience.",
                4.0,
                ["Plan de réponse aux incidents",
                 "Registre des incidents avec délais",
                 "Post-mortems documentés"],
                maps_to=["A.5.26", "A.5.27", "MA05-20-07"]),
        control("HIT-10", "Continuité et conformité",
                "10 Business Continuity and Compliance",
                "Un plan de continuité est maintenu et testé, et la conformité aux exigences "
                "légales, réglementaires et contractuelles est suivie avec preuve.",
                4.0,
                ["Plan de continuité testé",
                 "Registre des obligations légales",
                 "Preuve de revue de conformité"],
                maps_to=["A.5.29", "A.5.31", "A.5.30"]),
    ],
))

# ══════════════════════════════════════════════════════════════════════════
# NIS 2 — Directive (EU) 2022/2555
# ══════════════════════════════════════════════════════════════════════════
results.append(emit(
    id="nis2",
    name="NIS 2 — Directive (UE) 2022/2555",
    version="2022/2555",
    authority="Union européenne — ENISA et autorités nationales",
    source_url="",
    description=(
        "Obligations de gestion des risques de cybersécurité pour les entités essentielles "
        "et importantes, telles que listées à l'article 21. La sélection couvre les dix "
        "domaines de mesures exigés, avec la gouvernance et la notification d'incident."
    ),
    disclaimer=(
        "La transposition nationale détermine les entités effectivement concernées. Ce "
        "fichier reformule les exigences de l'article 21 pour l'évaluation et ne "
        "reproduit pas le texte de la directive."
    ),
    extra={
        "granularity": "article",
        "category": "security",
        "coverage_note": "Article 21(2) énumère dix domaines de mesures ; cette sélection "
                         "couvre les dix domaines plus la notification d'incident art. 23.",
    },
    controls=[
        control("NIS2-21-a", "Analyse de risque et politique de sécurité",
                "Art. 21(2)(a) — Politiques",
                "Des politiques d'analyse de risque et de sécurité des systèmes d'information "
                "sont approuvées par la direction, appliquées et revues, avec une méthode "
                "d'analyse de risque documentée et répétable.",
                4.5,
                ["Politique de sécurité approuvée",
                 "Méthode d'analyse de risque documentée",
                 "Rapport d'analyse de risque daté"],
                maps_to=["A.5.1", "A.5.8", "MA05-20-02"]),
        control("NIS2-21-b", "Traitement des incidents de sécurité",
                "Art. 21(2)(b) — Incidents",
                "Les incidents sont détectés, traités et documentés selon une procédure "
                "définie, avec des rôles attribués et une capacité de réponse hors heures "
                "ouvrées.",
                4.5,
                ["Plan de réponse aux incidents avec astreinte",
                 "Registre d'incidents",
                 "Preuve d'exercice de simulation"],
                maps_to=["A.5.24", "A.5.26", "MA05-20-07"]),
        control("NIS2-21-c", "Continuité d'activité et reprise après sinistre",
                "Art. 21(2)(c) — Continuité",
                "La continuité des services est assurée par des sauvegardes, une redondance "
                "et un plan de reprise testé, avec des objectifs de temps et de perte de "
                "données définis.",
                4.5,
                ["Plan de continuité et de reprise",
                 "Preuve de test de restauration",
                 "Objectifs RTO/RPO documentés"],
                maps_to=["A.5.29", "A.5.30", "A.8.13", "MA05-20-08"]),
        control("NIS2-21-d", "Sécurité de la chaîne d'approvisionnement",
                "Art. 21(2)(d) — Chaîne d'approvisionnement",
                "Les risques liés aux fournisseurs et prestataires directs sont évalués et "
                "gérés, avec des exigences de sécurité contractuelles et une surveillance de "
                "la qualité de service.",
                4.0,
                ["Évaluation de risque fournisseur",
                 "Clauses de sécurité contractuelles",
                 "Registre fournisseurs avec criticité"],
                maps_to=["A.5.19", "A.5.21", "A.5.22", "MA05-20-09"]),
        control("NIS2-21-e", "Acquisition, développement et maintenance",
                "Art. 21(2)(e) — Développement",
                "La sécurité est intégrée dans l'acquisition, le développement et la "
                "maintenance des systèmes, avec des exigences de sécurité et une gestion des "
                "vulnérabilités traitée dans des délais définis.",
                4.0,
                ["Exigences de sécurité dans les projets",
                 "Registre des vulnérabilités avec délais de correction",
                 "Procédure de gestion des correctifs"],
                maps_to=["A.8.8", "A.8.25", "MA05-20-05"]),
        control("NIS2-21-f", "Évaluation de l'efficacité des mesures",
                "Art. 21(2)(f) — Évaluation",
                "L'efficacité des mesures de gestion des risques est évaluée périodiquement, "
                "par des tests, des revues ou des évaluations indépendantes, et les résultats "
                "alimentent un plan d'action.",
                3.5,
                ["Rapport d'évaluation des mesures",
                 "Plan d'action issu de l'évaluation",
                 "Preuve de suivi des actions"],
                maps_to=["A.5.35", "A.5.36"]),
        control("NIS2-21-g", "Cybersécurité et hygiène de base",
                "Art. 21(2)(g) — Hygiène",
                "Des pratiques d'hygiène de base sont appliquées : formation, gestion des "
                "identifiants, journalisation, durcissement des configurations et contrôle "
                "des logiciels autorisés.",
                3.5,
                ["Programme de formation",
                 "Configuration de référence durcie",
                 "Inventaire des logiciels autorisés"],
                maps_to=["A.6.3", "A.8.9", "A.8.19"]),
        control("NIS2-21-h", "Cryptographie et chiffrement",
                "Art. 21(2)(h) — Cryptographie",
                "Une politique d'usage de la cryptographie est définie et appliquée : "
                "algorithmes et longueurs de clés approuvés, chiffrement en transit et au "
                "repos, gestion du cycle de vie des clés.",
                4.0,
                ["Politique cryptographique",
                 "Inventaire des algorithmes et clés",
                 "Procédure de rotation et de révocation"],
                maps_to=["A.8.24", "MA09-08-06"]),
        control("NIS2-21-i", "Sécurité des ressources humaines et contrôle d'accès",
                "Art. 21(2)(i) — Personnel et accès",
                "Les politiques de sécurité des ressources humaines et de contrôle d'accès "
                "sont appliquées : vérification avant embauche, formation, moindre privilège, "
                "comptes nominatifs et revue des habilitations.",
                4.0,
                ["Politique RH de sécurité",
                 "Preuve de moindre privilège",
                 "Revue périodique des habilitations"],
                maps_to=["A.6.1", "A.6.3", "A.8.2", "MA05-20-11"]),
        control("NIS2-21-j", "Authentification multifacteur et communications sécurisées",
                "Art. 21(2)(j) — MFA",
                "L'authentification multifacteur est exigée pour les accès distants et les "
                "comptes privilégiés, et les communications vocales, vidéo et textuelles "
                "sensibles sont chiffrées.",
                4.5,
                ["Configuration MFA sur les accès distants et admin",
                 "Preuve de chiffrement des communications sensibles"],
                maps_to=["A.8.5", "A.5.14", "MA05-20-11"]),
        control("NIS2-23", "Notification d'incident significatif",
                "Art. 23 — Notification",
                "Un incident significatif est notifié à l'autorité compétente ou au CSIRT "
                "dans les délais réglementaires, avec une alerte précoce, une notification "
                "détaillée et un rapport final.",
                5.0,
                ["Procédure de notification avec jalons horaires",
                 "Modèles d'alerte, de notification et de rapport",
                 "Registre des notifications effectuées"],
                maps_to=["A.5.5", "A.5.26", "MA05-20-07"]),
    ],
))

# ══════════════════════════════════════════════════════════════════════════
# Cyber Essentials (UK NCSC)
# ══════════════════════════════════════════════════════════════════════════
results.append(emit(
    id="cyber-essentials",
    name="Cyber Essentials — UK NCSC",
    version="2024 (Montpellier)",
    authority="UK National Cyber Security Centre",
    source_url="",
    description=(
        "Cinq contrôles techniques de base exigés pour la certification Cyber Essentials, "
        "avec les exigences détaillées de la dernière révision des questions."
    ),
    disclaimer=(
        "La certification est délivrée par un organisme de certification agréé. Ce fichier "
        "reformule les exigences des cinq contrôles pour la préparation."
    ),
    extra={
        "granularity": "control-area",
        "category": "security",
        "coverage_note": "Cinq domaines de contrôle. Chaque domaine regroupe plusieurs "
                        "exigences techniques détaillées dans le questionnaire officiel.",
    },
    controls=[
        control("CE-1", "Pare-feux et configuration des passerelles",
                "1. Firewalls",
                "Un pare-feu protège chaque connexion à Internet, avec une règle par défaut "
                "de refus sur le trafic entrant et une configuration approuvée par une "
                "personne compétente. Les services d'administration ne sont jamais exposés "
                "directement à Internet.",
                4.0,
                ["Inventaire des pare-feux et de leur périmètre",
                 "Capture de la politique par défaut",
                 "Preuve de revue de configuration"],
                maps_to=["A.8.20", "A.8.9", "MA05-20-12"]),
        control("CE-2", "Configuration sécurisée des appareils et logiciels",
                "2. Secure configuration",
                "Les appareils sont configurés de manière sûre : comptes par défaut supprimés "
                "ou renommés, services et logiciels inutiles désactivés, fonctionnalités "
                "d'auto-exécution désactivées et authentification exigée.",
                3.5,
                ["Configuration de référence par type d'appareil",
                 "Preuve de suppression des comptes par défaut",
                 "Inventaire des services exposés"],
                maps_to=["A.8.9", "A.8.19", "MA05-20-11"]),
        control("CE-3", "Contrôle des accès",
                "3. User access control",
                "L'accès est restreint aux personnes qui en ont besoin, avec des comptes "
                "nominatifs, des privilèges d'administration limités et accordés séparément, "
                "et une authentification multifacteur pour les accès distants.",
                4.0,
                ["Liste des comptes nominatifs",
                 "Preuve de séparation des comptes d'administration",
                 "Configuration MFA sur les accès distants"],
                maps_to=["A.8.2", "A.8.5", "MA05-20-11"]),
        control("CE-4", "Protection contre les malwares",
                "4. Malware protection",
                "Chaque appareil est protégé par une solution anti-malware à jour, ou par des "
                "contrôles équivalents documentés (liste blanche applicative, blocage des "
                "exécutables non approuvés).",
                3.5,
                ["Preuve de déploiement de la protection",
                 "Preuve de mise à jour automatique",
                 "Justification des contrôles alternatifs"],
                maps_to=["A.8.7", "MA05-20-06"]),
        control("CE-5", "Gestion des mises à jour",
                "5. Security update management",
                "Les logiciels et micrologiciels sont maintenus à jour, avec un inventaire "
                "des actifs supportés, une suppression des logiciels non supportés et un "
                "délai de correction de 14 jours pour les vulnérabilités critiques et élevées.",
                4.0,
                ["Inventaire des actifs avec version",
                 "Politique de délai de correction",
                 "Preuve de correction dans les délais"],
                maps_to=["A.8.8", "MA05-20-02"]),
    ],
))

# ══════════════════════════════════════════════════════════════════════════
# CIS Critical Security Controls v8.1
# ══════════════════════════════════════════════════════════════════════════
results.append(emit(
    id="cis-v8.1",
    name="CIS Critical Security Controls v8.1",
    version="8.1",
    authority="Center for Internet Security",
    source_url="",
    description=(
        "Dix-huit contrôles de sécurité priorisés, avec trois groupes d'implémentation "
        "(IG1 essentiel, IG2 intermédiaire, IG3 avancé). La sélection couvre chaque "
        "contrôle au niveau du contrôle, avec son groupe d'implémentation cible."
    ),
    disclaimer=(
        "CIS publie 18 contrôles et plus de 150 sauvegardes. Ce fichier couvre les 18 "
        "contrôles ; les sauvegardes détaillées relèvent du document CIS."
    ),
    extra={
        "granularity": "control",
        "category": "security",
        "coverage_note": "18 contrôles sur 18. Les sauvegardes (safeguards) de chaque "
                        "contrôle ne sont pas individualisées dans ce jeu.",
    },
    controls=[
        control("CIS-01", "Inventaire et contrôle des actifs matériels",
                "CSC 1 — Inventaire matériel",
                "Un inventaire à jour des actifs matériels autorisés est tenu, avec un "
                "propriétaire et une procédure de traitement des actifs non autorisés.",
                4.0,
                ["Inventaire matériel à jour",
                 "Procédure d'identification des actifs non autorisés"],
                maps_to=["A.5.9", "MA05-20-03"]),
        control("CIS-02", "Inventaire et contrôle des actifs logiciels",
                "CSC 2 — Inventaire logiciel",
                "Un inventaire des logiciels autorisés est tenu, et les logiciels non "
                "autorisés sont détectés et bloqués.",
                4.0,
                ["Inventaire logiciel autorisé",
                 "Preuve de blocage des logiciels non autorisés"],
                maps_to=["A.8.19", "A.5.9"]),
        control("CIS-03", "Gestion des données et des configurations",
                "CSC 3 — Protections des données",
                "Les données sont inventoriées, classifiées, chiffrées au repos et en "
                "transit, et les configurations de sécurité sont maîtrisées et sauvegardées.",
                4.0,
                ["Inventaire des données avec classification",
                 "Preuve de chiffrement",
                 "Sauvegarde des configurations"],
                maps_to=["A.8.24", "A.8.9", "MA05-20-03"]),
        control("CIS-04", "Configuration sécurisée des actifs et logiciels",
                "CSC 4 — Configuration sécurisée",
                "Des configurations de référence durcies sont établies, appliquées et "
                "contrôlées, avec détection d'écart et gestion des verrouillages.",
                4.0,
                ["Configurations de référence approuvées",
                 "Rapport de détection d'écart",
                 "Procédure de gestion des exceptions"],
                maps_to=["A.8.9"]),
        control("CIS-05", "Gestion des comptes",
                "CSC 5 — Comptes",
                "Les comptes sont inventoriés et contrôlés : comptes nominatifs, revue "
                "périodique, désactivation des comptes inactifs et gestion des comptes "
                "privilégiés.",
                4.5,
                ["Inventaire des comptes avec type",
                 "Rapport des comptes inactifs",
                 "Liste des comptes privilégiés"],
                maps_to=["A.5.16", "A.8.2", "MA05-20-11"]),
        control("CIS-06", "Gestion du contrôle d'accès",
                "CSC 6 — Accès",
                "L'accès est accordé selon le besoin métier, avec moindre privilège, "
                "authentification multifacteur et révocation effective au départ.",
                4.5,
                ["Matrice d'accès par rôle",
                 "Configuration MFA",
                 "Preuve de révocation au départ"],
                maps_to=["A.5.15", "A.8.5", "A.8.2"]),
        control("CIS-07", "Gestion continue des vulnérabilités",
                "CSC 7 — Vulnérabilités",
                "Les vulnérabilités sont analysées en continu sur les actifs et applications, "
                "corrigées selon des délais définis, et les exceptions sont suivies.",
                4.5,
                ["Rapports d'analyse de vulnérabilités",
                 "Délais de remédiation par criticité",
                 "Registre des exceptions"],
                maps_to=["A.8.8", "MA05-20-02"]),
        control("CIS-08", "Gestion des journaux d'audit",
                "CSC 8 — Journaux",
                "Les journaux d'audit sont collectés, centralisés, protégés et conservés pour "
                "une durée suffisante, avec des alertes sur les événements critiques.",
                4.0,
                ["Inventaire des sources de journaux",
                 "Configuration de centralisation et de protection",
                 "Preuve de revue et d'alerte"],
                maps_to=["A.8.15", "A.8.16", "MA05-20-06"]),
        control("CIS-09", "Protection des e-mails et navigateurs",
                "CSC 9 — Messagerie et web",
                "Les menaces par messagerie et par le web sont filtrées et contenues, avec "
                "isolation du contenu et blocage des extensions non approuvées.",
                3.0,
                ["Configuration de filtrage",
                 "Preuve de blocage d'une menace test"],
                maps_to=["A.8.7"]),
        control("CIS-10", "Défenses contre les logiciels malveillants",
                "CSC 10 — Malwares",
                "Des défenses anti-malware sont déployées et mises à jour, avec analyse "
                "comportementale et capacité de nettoyage documentée.",
                3.5,
                ["Preuve de déploiement et de mise à jour",
                 "Procédure de nettoyage"],
                maps_to=["A.8.7"]),
        control("CIS-11", "Récupération des données",
                "CSC 11 — Sauvegarde",
                "Une politique de sauvegarde et de restauration est appliquée, testée et "
                "documentée, avec des objectifs de temps et de perte définis et une "
                "protection contre les rançongiciels.",
                4.0,
                ["Politique de sauvegarde",
                 "Preuve de restauration testée",
                 "Couverture de la protection anti-rançongiciel"],
                maps_to=["A.8.13", "MA05-20-08"]),
        control("CIS-12", "Gestion de l'infrastructure réseau",
                "CSC 12 — Réseau",
                "L'architecture réseau est sécurisée et documentée : segmentation, "
                "durcissement des équipements et gestion des flux.",
                4.0,
                ["Schéma d'architecture réseau",
                 "Configuration durcie des équipements",
                 "Matrice des flux autorisés"],
                maps_to=["A.8.20", "A.8.22", "MA05-20-12"]),
        control("CIS-13", "Surveillance et défense du réseau",
                "CSC 13 — Détection réseau",
                "Le trafic réseau est surveillé pour détecter les menaces, avec une "
                "architecture de défense et une capacité de blocage documentée.",
                3.5,
                ["Preuve de surveillance du trafic",
                 "Procédure de blocage"],
                maps_to=["A.8.16", "MA05-20-06"]),
        control("CIS-14", "Formation et sensibilisation",
                "CSC 14 — Sensibilisation",
                "Le personnel est sensibilisé aux menaces et formé à la reconnaître, avec un "
                "programme structuré, tracé et mis à jour.",
                3.0,
                ["Politique de sensibilisation",
                 "Registre de formation",
                 "Preuve d'exercice de simulation"],
                maps_to=["A.6.3"]),
        control("CIS-15", "Gestion des prestataires",
                "CSC 15 — Fournisseurs",
                "Un inventaire des prestataires est tenu, la sécurité est exigée "
                "contractuellement et la conformité est vérifiée périodiquement.",
                3.5,
                ["Inventaire des prestataires",
                 "Clauses de sécurité contractuelles",
                 "Preuve de vérification de conformité"],
                maps_to=["A.5.19", "A.5.22", "MA05-20-09"]),
        control("CIS-16", "Sécurité des logiciels applicatifs",
                "CSC 16 — Applications",
                "Les applications sont auditées et surveillées pour détecter les "
                "vulnérabilités, avec un cycle de développement sécurisé et une gestion des "
                "composants tiers.",
                4.0,
                ["Intégration des tests de sécurité au pipeline",
                 "Inventaire des composants tiers",
                 "Procédure de correction des vulnérabilités applicatives"],
                maps_to=["A.8.25", "A.8.26", "MA05-20-05"]),
        control("CIS-17", "Gestion de la réponse aux incidents",
                "CSC 17 — Incidents",
                "Un plan de réponse aux incidents est défini, exercé et maintenu, avec des "
                "contacts, des rôles et des scénarios de crise documentés.",
                4.0,
                ["Plan de réponse aux incidents",
                 "Preuve d'exercice annuel",
                 "Liste de contacts d'urgence à jour"],
                maps_to=["A.5.24", "A.5.26", "MA05-20-07"]),
        control("CIS-18", "Tests de pénétration",
                "CSC 18 — Validation",
                "Des tests adversariaux autorisés sont réalisés périodiquement sur le "
                "périmètre convenu, avec un périmètre signé, un reporting et une "
                "vérification de correction.",
                4.0,
                ["Périmètre et autorisation écrits",
                 "Rapport de résultats avec sévérités",
                 "Preuve de vérification de correction"],
                maps_to=["A.8.29", "A.8.34", "MA05-20-05"]),
    ],
))

# ══════════════════════════════════════════════════════════════════════════
# Essential Eight (ACSC)
# ══════════════════════════════════════════════════════════════════════════
results.append(emit(
    id="essential-eight",
    name="Essential Eight — Australian Cyber Security Centre",
    version="2024",
    authority="Australian Cyber Security Centre (ACSC)",
    source_url="",
    description=(
        "Huit mesures d'atténuation priorisées, chacune évaluée selon un modèle de "
        "maturité à trois niveaux. La sélection couvre les huit mesures au niveau de "
        "la mesure, avec les cibles de maturité."
    ),
    disclaimer=(
        "Cadre volontaire australien. Ce fichier reformule les huit mesures et ne "
        "reproduit pas les guides de mise en œuvre de l'ACSC."
    ),
    extra={
        "granularity": "mitigation",
        "category": "security",
        "coverage_note": "Huit mesures sur huit. Le modèle de maturité ML1-ML3 n'est pas "
                        "individualisé par niveau dans ce jeu.",
    },
    controls=[
        control("E8-01", "Listes blanches d'applications",
                "M1 — Application control",
                "Seuls les exécutables explicitement approuvés peuvent s'exécuter sur les "
                "postes et serveurs, avec une liste blanche maintenue et vérifiée.",
                4.5,
                ["Inventaire des applications approuvées",
                 "Preuve de blocage d'un exécutable non approuvé",
                 "Procédure d'ajout à la liste blanche"],
                maps_to=["A.8.19", "A.8.7"]),
        control("E8-02", "Correctifs applicatifs",
                "M2 — Patch applications",
                "Les correctifs des applications et navigateurs sont appliqués dans les 48 "
                "heures pour les vulnérabilités critiques et les applications exposées.",
                4.5,
                ["Inventaire des applications avec version",
                 "Politique de délai de correction",
                 "Rapport de conformité aux délais"],
                maps_to=["A.8.8", "MA05-20-02"]),
        control("E8-03", "Durcissement des applications Microsoft Office",
                "M3 — Office hardening",
                "Les fonctionnalités d'Office les plus exploitées (macros, OLE, ActiveX) "
                "sont désactivées ou restreintes, avec des exceptions documentées.",
                3.0,
                ["Configuration de durcissement Office",
                 "Liste des exceptions et justification"],
                maps_to=["A.8.9"]),
        control("E8-04", "Restriction des privilèges d'administration",
                "M4 — Restrict admin privileges",
                "Les privilèges d'administration sont limités aux personnes qui en ont besoin, "
                "avec un compte d'administration distinct et une élévation justifiée.",
                4.5,
                ["Liste des administrateurs",
                 "Preuve de comptes distincts",
                 "Journal des élévations"],
                maps_to=["A.8.2", "MA05-20-11"]),
        control("E8-05", "Durcissement des systèmes d'exploitation",
                "M5 — OS hardening",
                "Les systèmes sont durcis selon une configuration de référence, avec "
                "suppression des services et comptes inutiles et activation des contrôles "
                "de sécurité natifs.",
                4.0,
                ["Configuration de référence par OS",
                 "Rapport de conformité des systèmes",
                 "Preuve de revue"],
                maps_to=["A.8.9"]),
        control("E8-06", "Authentification multifacteur",
                "M6 — Multi-factor authentication",
                "L'authentification multifacteur est exigée pour tous les accès distants, "
                "les comptes privilégiés et les accès aux données sensibles.",
                4.5,
                ["Périmètre MFA documenté",
                 "Preuve d'application sur les accès distants et admin"],
                maps_to=["A.8.5", "MA05-20-11"]),
        control("E8-07", "Correctifs des systèmes d'exploitation",
                "M7 — Patch operating systems",
                "Les correctifs des systèmes d'exploitation sont appliqués dans un délai "
                "défini selon la criticité, avec un inventaire des systèmes supportés.",
                4.5,
                ["Inventaire des OS avec version",
                 "Politique de délai de correction",
                 "Rapport de conformité"],
                maps_to=["A.8.8", "MA05-20-02"]),
        control("E8-08", "Sauvegardes régulières",
                "M8 — Regular backups",
                "Les données, logiciels et configurations critiques sont sauvegardés "
                "régulièrement, avec une restauration testée et une copie hors ligne ou "
                "immuable.",
                4.5,
                ["Politique de sauvegarde",
                 "Preuve de test de restauration",
                 "Preuve d'immutabilité des copies"],
                maps_to=["A.8.13", "MA05-20-08"]),
    ],
))

# ------------------------------------------------------------------ validate
sys.exit(report(results))
