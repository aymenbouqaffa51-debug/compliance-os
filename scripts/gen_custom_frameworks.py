"""Custom frameworks: ship a starter scaffold, not an empty container.

Vanta ships templates for custom frameworks too, and for good reason: an empty
list gives a customer nothing to react to. But a "custom" control list that
pretends to be authoritative is worse than empty, so these twenty starters are
explicitly labelled:

* every control carries `guidance` saying it is a template to be replaced
* the ids are prefixed `CUSTOM-` so nobody mistakes them for a published standard
* the file's `custom: true` flag tells the UI to surface an edit affordance

The twenty are the questions that recur in nearly every customer security
questionnaire a Moroccan vendor receives from an EU buyer: access, encryption,
backups, incident handling, subprocessors, data location. A customer imports the
scaffold, keeps what applies and rewrites the rest against their own policy.
"""

from __future__ import annotations

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from _framework_authoring import control, emit, report  # noqa: E402

_TEMPLATE = ("Modèle à remplacer. Ce contrôle est un point de départ pour un référentiel "
             "personnalisé : reformulez l'objectif et les preuves attendues selon votre "
             "politique interne ou le questionnaire de votre client.")

results: list[dict] = []

results.append(emit(
    id="custom-frameworks",
    name="Custom Frameworks — référentiels internes et clients",
    version="scaffold 1",
    authority="Défini par le client",
    source_url="",
    description=(
        "Référentiel personnalisable : exigences internes, questionnaire d'acheteur, "
        "cahier des charges sectoriel ou référentiel national non couvert par un jeu "
        "livré. Le jeu inclus est un échafaudage de vingt questions récurrentes, "
        "destiné à être remplacé par les exigences réelles de l'organisation."
    ),
    disclaimer=(
        "Les contrôles CUSTOM-* sont des modèles, pas une norme. Ils ne sont adossés à "
        "aucun référentiel publié et ne doivent pas être présentés comme tels à un "
        "client ou à un auditeur. Remplacez-les par vos exigences réelles avant toute "
        "utilisation en production."
    ),
    extra={
        "granularity": "customer-defined",
        "category": "other",
        "custom": True,
        "coverage_note": "Vingt contrôles modèles fournis comme point de départ. "
                        "Le référentiel effectif est défini par le client.",
    },
    controls=[
        control("CUSTOM-01", "Politique de sécurité de l'information",
                "Gouvernance",
                "Une politique de sécurité approuvée par la direction définit les règles "
                "applicables à l'ensemble du personnel et des prestataires, et elle est revue "
                "à intervalle défini.",
                3.0,
                ["Politique approuvée et datée", "Preuve de diffusion", "Historique des revues"],
                maps_to=["A.5.1"], guidance=_TEMPLATE),
        control("CUSTOM-02", "Attribution des responsabilités de sécurité",
                "Gouvernance",
                "Les responsabilités de sécurité sont attribuées nominativement, connues des "
                "équipes et documentées, avec un responsable désigné pour la sécurité de "
                "l'information.",
                2.5,
                ["Organigramme des responsabilités", "Fiches de fonction"],
                maps_to=["A.5.4"], guidance=_TEMPLATE),
        control("CUSTOM-03", "Inventaire des actifs",
                "Actifs",
                "Les actifs informationnels et techniques sont inventoriés, associés à un "
                "propriétaire et classifiés par sensibilité, avec une revue périodique.",
                3.0,
                ["Inventaire avec propriétaires", "Classification appliquée", "Preuve de revue"],
                maps_to=["A.5.9"], guidance=_TEMPLATE),
        control("CUSTOM-04", "Contrôle d'accès et moindre privilège",
                "Accès",
                "L'accès aux systèmes et données est accordé selon le besoin métier, avec "
                "comptes nominatifs, moindre privilège et revue périodique des habilitations.",
                3.5,
                ["Matrice des accès", "Preuve de revue", "Preuve de retrait au départ"],
                maps_to=["A.5.15", "A.8.2"], guidance=_TEMPLATE),
        control("CUSTOM-05", "Authentification multifacteur",
                "Accès",
                "L'authentification multifacteur est exigée pour les accès distants, les "
                "comptes à privilèges et les services exposés à Internet.",
                3.5,
                ["Périmètre MFA documenté", "Preuve d'application"],
                maps_to=["A.8.5"], guidance=_TEMPLATE),
        control("CUSTOM-06", "Gestion des comptes et des départs",
                "Accès",
                "Le cycle de vie des comptes est maîtrisé : création autorisée, suspension "
                "rapide et suppression au départ, avec un délai de révocation mesuré.",
                3.0,
                ["Procédure d'arrivée et de départ", "Preuve de révocation dans les délais"],
                maps_to=["A.5.16", "A.5.18"], guidance=_TEMPLATE),
        control("CUSTOM-07", "Chiffrement en transit",
                "Cryptographie",
                "Les données sont chiffrées en transit sur tous les réseaux non maîtrisés, "
                "avec des protocoles et suites cryptographiques à jour.",
                3.5,
                ["Inventaire des flux avec chiffrement", "Configuration TLS vérifiée"],
                maps_to=["A.8.24"], guidance=_TEMPLATE),
        control("CUSTOM-08", "Chiffrement au repos",
                "Cryptographie",
                "Les données sensibles sont chiffrées au repos, avec une gestion des clés "
                "documentée et une séparation des rôles d'administration des clés.",
                3.5,
                ["Preuve de chiffrement au repos", "Procédure de gestion des clés"],
                maps_to=["A.8.24"], guidance=_TEMPLATE),
        control("CUSTOM-09", "Gestion des vulnérabilités",
                "Exploitation",
                "Les vulnérabilités techniques sont identifiées par des analyses régulières "
                "et corrigées selon des délais définis par criticité, avec suivi des exceptions.",
                3.5,
                ["Rapports d'analyse", "Délais de correction par criticité", "Registre des exceptions"],
                maps_to=["A.8.8"], guidance=_TEMPLATE),
        control("CUSTOM-10", "Gestion des correctifs",
                "Exploitation",
                "Les correctifs de sécurité des systèmes et applications sont appliqués selon "
                "un calendrier défini, avec une traçabilité des applications réalisées.",
                3.0,
                ["Politique de correctifs avec délais", "Preuve d'application"],
                maps_to=["A.8.8"], guidance=_TEMPLATE),
        control("CUSTOM-11", "Journalisation et surveillance",
                "Exploitation",
                "Les événements de sécurité sont journalisés, centralisés, protégés contre "
                "l'altération et revus, avec une durée de conservation définie.",
                3.5,
                ["Sources de journaux", "Durée de conservation", "Preuve de revue"],
                maps_to=["A.8.15", "A.8.16"], guidance=_TEMPLATE),
        control("CUSTOM-12", "Sauvegarde et restauration",
                "Continuité",
                "Les données sont sauvegardées selon une politique définie et une restauration "
                "est réellement testée à intervalle planifié, avec un résultat conservé.",
                3.5,
                ["Politique de sauvegarde", "Preuve de restauration testée"],
                maps_to=["A.8.13"], guidance=_TEMPLATE),
        control("CUSTOM-13", "Gestion des incidents de sécurité",
                "Incidents",
                "Un incident de sécurité est détecté, qualifié, traité et documenté selon une "
                "procédure définie, avec une information des parties prenantes concernées.",
                3.5,
                ["Procédure de réponse", "Registre des incidents", "Post-mortem d'un incident"],
                maps_to=["A.5.26"], guidance=_TEMPLATE),
        control("CUSTOM-14", "Notification de violation de données",
                "Incidents",
                "Une violation de données personnelles est qualifiée et notifiée à l'autorité "
                "compétente et aux personnes concernées dans les délais applicables.",
                3.5,
                ["Procédure de notification avec délais", "Registre des violations évaluées"],
                maps_to=["A.5.26", "MA05-20-07"], guidance=_TEMPLATE),
        control("CUSTOM-15", "Sécurité des fournisseurs et sous-traitants",
                "Tiers",
                "Les fournisseurs et sous-traitants sont évalués avant contractualisation, "
                "liés par des exigences de sécurité écrites et suivis pendant la relation.",
                3.0,
                ["Évaluations fournisseurs", "Clauses de sécurité", "Registre des tiers"],
                maps_to=["A.5.19"], guidance=_TEMPLATE),
        control("CUSTOM-16", "Localisation et transfert des données",
                "Données",
                "La localisation des données est connue et documentée, et tout transfert hors "
                "du territoire repose sur une base documentée et une analyse d'impact.",
                3.0,
                ["Cartographie de localisation", "Base de transfert documentée"],
                maps_to=["A.5.14", "MA09-08-05"], guidance=_TEMPLATE),
        control("CUSTOM-17", "Durée de conservation et suppression",
                "Données",
                "Une durée de conservation est définie par catégorie de données et appliquée, "
                "avec une preuve de suppression à l'échéance.",
                3.0,
                ["Tableau des durées de conservation", "Preuve de purge"],
                maps_to=["A.5.33", "A.8.10"], guidance=_TEMPLATE),
        control("CUSTOM-18", "Sécurité du développement",
                "Applications",
                "Le cycle de développement intègre des exigences de sécurité : revue de code, "
                "analyse des dépendances et tests avant mise en production.",
                3.0,
                ["Guide de développement sécurisé", "Preuve de revue", "Analyse de dépendances"],
                maps_to=["A.8.25", "A.8.28"], guidance=_TEMPLATE),
        control("CUSTOM-19", "Sensibilisation du personnel",
                "Personnes",
                "Le personnel reçoit une sensibilisation à la sécurité à l'arrivée et à "
                "intervalle défini, avec une traçabilité de la réalisation.",
                2.0,
                ["Programme de sensibilisation", "Registre de participation"],
                maps_to=["A.6.3"], guidance=_TEMPLATE),
        control("CUSTOM-20", "Continuité et reprise d'activité",
                "Continuité",
                "Un plan de continuité couvre les services critiques, définit des objectifs "
                "de reprise et il est testé à intervalle planifié.",
                3.0,
                ["Plan de continuité", "Objectifs RTO/RPO", "Preuve de test"],
                maps_to=["A.5.29", "A.5.30"], guidance=_TEMPLATE),
    ],
))

sys.exit(report(results))
