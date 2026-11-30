"""Complete the ISO/IEC 27001:2022 Annex A dataset to all 93 controls.

The shipped file carries 61 controls; Annex A has 93 (37 + 8 + 14 + 34 across
the four 2022 themes). This script adds the 32 missing ones in the file's own
voice and style — a short operational objective, the evidence an auditor will
actually ask for, and cross-mapping to Moroccan obligations where a genuine
correspondence exists.

Two rules held throughout:

1. **No ISO normative text is reproduced.** Each `objective` is an operational
   paraphrase for assessment purposes, matching the file's own disclaimer.
2. **`maps_to` only where the correspondence is real.** Mapping a physical
   perimeter control onto Loi 05-20 would be padding; mapping access
   revocation onto MA05-20-11 and MA09-08-06 is defensible. Where no Moroccan
   obligation genuinely applies, `maps_to` is omitted rather than invented.
"""

from __future__ import annotations

import pathlib
import sys

import yaml

FRAMEWORK = pathlib.Path("compliance_os/data/frameworks/iso-27001-2022.yaml")

# (ref, title_fr, theme, objective_fr, weight, evidence[], maps_to[])
NEW_CONTROLS: list[tuple] = [
    # ── A.5 Organizational ────────────────────────────────────────────────
    (
        "A.5.3",
        "Séparation des tâches",
        "A.5 Organisationnel",
        "Les tâches et responsabilités incompatibles sont séparées afin de réduire "
        "le risque de fraude, d'erreur ou de détournement de privilège. La séparation "
        "est décrite et vérifiée, notamment entre développement, mise en production "
        "et contrôle des accès.",
        2.0,
        [
            "Matrice des rôles et incompatibilités documentée",
            "Preuve de séparation entre développement et production",
            "Revue périodique des attributions sensibles",
        ],
        ["MA05-20-11"],
    ),
    (
        "A.5.5",
        "Relation avec les autorités",
        "A.5 Organisationnel",
        "Des contacts sont établis avec les autorités compétentes et les organismes "
        "de régulation, et les modalités d'échange sont définies. Au Maroc, la "
        "notification d'incident impliquant des données personnelles se fait auprès "
        "de la CNDP ; la coordination sectorielle se fait avec la DGSSI pour les "
        "entités concernées.",
        2.0,
        [
            "Liste des autorités et points de contact",
            "Procédure de notification (CNDP, DGSSI)",
            "Preuve d'un test ou d'un échange récent",
        ],
        ["MA05-20-07", "MA09-08-01"],
    ),
    (
        "A.5.6",
        "Relation avec les groupes d'intérêt et les forums spécialisés",
        "A.5 Organisationnel",
        "Des relations avec les communautés professionnelles, forums et groupes de "
        "partage permettent de maintenir la veille, d'échanger sur les vulnérabilités "
        "et d'aligner les pratiques sur l'état de l'art.",
        1.0,
        [
            "Liste des adhésions et participations",
            "Preuve de veille (bulletins, comptes-rendus)",
        ],
        [],
    ),
    (
        "A.5.8",
        "Sécurité de l'information dans la gestion de projet",
        "A.5 Organisationnel",
        "La sécurité est intégrée dès la conception et tout au long du projet : "
        "exigences de sécurité formalisées, analyse de risque projet, revues de "
        "sécurité aux jalons et prise en compte de la protection des données "
        "personnelles avant la mise en service.",
        2.0,
        [
            "Exigences de sécurité dans le cahier des charges",
            "Analyse de risque par projet",
            "Trace de revue de sécurité avant mise en service",
        ],
        ["MA05-20-02", "MA09-08-06"],
    ),
    (
        "A.5.32",
        "Droits de propriété intellectuelle",
        "A.5 Organisationnel",
        "Les obligations légales sur la propriété intellectuelle et l'usage de "
        "logiciels sont identifiées et respectées. Les composants tiers (bibliothèques, "
        "modèles, contenus) sont inventoriés avec leur licence afin d'éviter une "
        "exposition juridique.",
        1.0,
        ["Inventaire des licences logicielles", "Politique d'usage des composants tiers"],
        [],
    ),
    (
        "A.5.35",
        "Revue indépendante de la sécurité de l'information",
        "A.5 Organisationnel",
        "La sécurité de l'information est revue de manière indépendante à intervalles "
        "planifiés, ou lors de changements majeurs. La revue est proportionnée à "
        "l'importance du périmètre examiné et s'appuie sur des preuves, non sur des "
        "déclarations.",
        2.0,
        [
            "Rapport de revue indépendante daté",
            "Plan d'action issu de la revue",
            "Preuve de traitement des écarts",
        ],
        ["MA05-20-05"],
    ),
    (
        "A.5.36",
        "Conformité aux politiques, règles et normes de sécurité",
        "A.5 Organisationnel",
        "La conformité aux politiques internes et aux exigences externes est vérifiée "
        "et prouvée régulièrement. Les écarts sont tracés, avec un responsable et une "
        "échéance, et leur correction est vérifiée.",
        2.0,
        [
            "Programme de contrôle de conformité",
            "Registre des écarts et plan de correction",
            "Preuve de clôture des écarts",
        ],
        ["MA05-20-05"],
    ),
    (
        "A.5.37",
        "Procédures d'exploitation documentées",
        "A.5 Organisationnel",
        "Les procédures d'exploitation des systèmes, des services et du traitement des "
        "données sont documentées, tenues à jour et accessibles aux personnes qui en "
        "ont besoin. Les opérations courantes ne reposent pas sur la mémoire d'une "
        "seule personne.",
        1.0,
        ["Procédures d'exploitation documentées", "Preuve de revue périodique"],
        ["MA05-20-01"],
    ),
    # ── A.6 People ────────────────────────────────────────────────────────
    (
        "A.6.1",
        "Sélection du personnel",
        "A.6 Personnes",
        "Les vérifications antérieures à l'embauche sont menées selon la loi "
        "applicable, le rôle et le niveau de sensibilité des données accessibles. Les "
        "critères sont proportionnés et leurs limites juridiques sont respectées.",
        1.5,
        [
            "Critères de vérification par type de poste",
            "Preuve de vérification (modèle anonymisé)",
            "Clause de conformité au droit du travail",
        ],
        [],
    ),
    (
        "A.6.2",
        "Termes et conditions d'emploi",
        "A.6 Personnes",
        "Les obligations de sécurité et de confidentialité sont formalisées dans le "
        "contrat ou un avenant signé, avant l'accès aux informations. Le salarié et, "
        "le cas échéant, les sous-traitants acceptent explicitement leurs "
        "responsabilités.",
        2.0,
        [
            "Clause de confidentialité signée",
            "Avenant sécurité / protection des données",
            "Preuve de signature avant accès",
        ],
        ["MA09-08-09"],
    ),
    (
        "A.6.7",
        "Travail à distance",
        "A.6 Personnes",
        "Les activités en télétravail sont sécurisées : poste géré, accès distant "
        "chiffré contrôlé, périmètre physique adapté et règles explicites sur "
        "l'impression, le stockage local et l'usage des réseaux publics.",
        1.5,
        [
            "Politique de travail à distance",
            "Preuve d'accès distant chiffré",
            "Attestation d'acceptation par les collaborateurs",
        ],
        ["MA05-20-11"],
    ),
    (
        "A.6.8",
        "Déclaration d'événement de sécurité",
        "A.6 Personnes",
        "Un mécanisme simple et connu permet à tout collaborateur de signaler "
        "rapidement un événement ou une faiblesse suspectée, sans crainte de sanction, "
        "et les signalements sont traités selon la procédure d'incident.",
        1.5,
        [
            "Canal de signalement communiqué",
            "Procédure de tri des signalements",
            "Trace d'un signalement traité",
        ],
        ["MA05-20-07"],
    ),
    # ── A.7 Physical ──────────────────────────────────────────────────────
    (
        "A.7.2",
        "Périmètre de sécurité physique",
        "A.7 Physique",
        "Des périmètres de sécurité protègent les zones contenant des informations et "
        "des actifs. Les limites sont définies, visibles et justifiées, et les zones "
        "de haute sécurité sont séparées des zones ouvertes.",
        1.5,
        ["Plan des zones et périmètres", "Preuve de contrôle d'accès par zone"],
        [],
    ),
    (
        "A.7.3",
        "Sécurisation des bureaux, des salles et des équipements",
        "A.7 Physique",
        "Les bureaux, salles et équipements sont protégés selon leur sensibilité : "
        "fermeture, contrôle d'accès, protection contre l'environnement (eau, "
        "incendie, alimentation) et présence d'issu de secours.",
        1.5,
        ["Description des protections physiques", "Preuve de contrôle d'accès aux salles"],
        [],
    ),
    (
        "A.7.5",
        "Protection contre les menaces physiques et environnementales",
        "A.7 Physique",
        "Une protection est en place contre les menaces physiques et "
        "environnementales (incendie, dégât d'eau, surtension, température), "
        "proportionnée au risque et vérifiée périodiquement.",
        1.5,
        [
            "Inventaire des mesures de protection",
            "Preuve de maintenance / test (onduleurs, détection)",
        ],
        [],
    ),
    (
        "A.7.6",
        "Travail dans les zones sécurisées",
        "A.7 Physique",
        "Les activités dans les zones sécurisées sont encadrées : autorisation, "
        "traçabilité des entrées, escorte des visiteurs, restriction des appareils "
        "enregistreurs et fin d'accès lors d'un départ.",
        1.5,
        ["Règlement des zones sécurisées", "Registre des entrées et sorties"],
        [],
    ),
    (
        "A.7.7",
        "Bureau propre et écran vide",
        "A.7 Physique",
        "Des règles de bureau propre et d'écran vide réduisent l'exposition visuelle "
        "des informations sensibles, avec verrouillage automatique des sessions et "
        "rangement des supports.",
        1.0,
        ["Règle écrite et diffusée", "Preuve de verrouillage automatique"],
        [],
    ),
    (
        "A.7.8",
        "Emplacement et protection des équipements",
        "A.7 Physique",
        "Les équipements sont positionnés et protégés de manière à réduire les risques "
        "d'accès non autorisé, de dégât et de vol, en tenant compte de la sensibilité "
        "des informations traitées.",
        1.0,
        ["Plan d'implantation", "Preuve de fixation / protection des équipements"],
        [],
    ),
    (
        "A.7.9",
        "Sécurité des actifs hors locaux",
        "A.7 Physique",
        "Les actifs sortis des locaux (postes portables, supports amovibles, "
        "documents) sont protégés et suivis. Le transport des supports contenant des "
        "données personnelles est encadré et son accès limité.",
        2.0,
        [
            "Politique de sortie d'actifs",
            "Registre des actifs nomades",
            "Preuve de chiffrement des postes portables",
        ],
        ["MA09-08-06"],
    ),
    (
        "A.7.10",
        "Supports de stockage",
        "A.7 Physique",
        "Les supports de stockage sont gérés selon leur classification tout au long de "
        "leur cycle de vie : acquisition, usage, transport, mise au rebut ou "
        "réutilisation, avec effacement prouvé avant réaffectation.",
        2.0,
        [
            "Procédure de gestion des supports",
            "Preuve d'effacement avant mise au rebut",
            "Registre des supports sensibles",
        ],
        ["MA09-08-06"],
    ),
    (
        "A.7.11",
        "Services généraux",
        "A.7 Physique",
        "Les équipements de support (alimentation, climatisation, câblage, télécoms) "
        "sont maintenus et leur défaillance est anticipée, afin que leur panne ne "
        "devienne pas un incident de service.",
        1.0,
        ["Contrat / plan de maintenance", "Preuve de test des éléments critiques"],
        [],
    ),
    (
        "A.7.12",
        "Sécurité du câblage",
        "A.7 Physique",
        "Le câblage porteur d'information est protégé contre l'interception, "
        "l'interférence et le dommage, avec séparation des réseaux et étiquetage "
        "permettant d'identifier une connexion non autorisée.",
        1.0,
        ["Plan du câblage sécurisé", "Preuve de séparation des réseaux"],
        ["MA05-20-12"],
    ),
    (
        "A.7.13",
        "Maintenance des équipements",
        "A.7 Physique",
        "Les équipements sont maintenus correctement, dans le respect des calendriers "
        "et des règles du fournisseur, avec traçabilité des interventions et "
        "restriction des accès liés à la maintenance.",
        1.0,
        ["Calendrier de maintenance", "Registre des interventions"],
        [],
    ),
    (
        "A.7.14",
        "Mise au rebut ou réutilisation sécurisée de l'équipement",
        "A.7 Physique",
        "Les équipements contenant des informations sont vérifiés, effacés ou "
        "détruits avant mise au rebut ou réutilisation. Les données sensibles et "
        "personnelles ne doivent pas être récupérables.",
        2.0,
        [
            "Procédure de mise au rebut",
            "Certificat d'effacement ou de destruction",
            "Registre des sorties d'équipement",
        ],
        ["MA09-08-07"],
    ),
    # ── A.8 Technological ─────────────────────────────────────────────────
    (
        "A.8.3",
        "Restriction d'accès à l'information",
        "A.8 Technologique",
        "L'accès aux informations et aux fonctions applicatives est restreint selon la "
        "politique de contrôle d'accès et le principe du moindre privilège. Les "
        "permissions accordées sont justifiées et revues.",
        3.0,
        [
            "Matrice des accès par application",
            "Preuve de revue des permissions",
            "Preuve de retrait lors d'un départ",
        ],
        ["MA05-20-11", "MA09-08-06"],
    ),
    (
        "A.8.6",
        "Gestion de la capacité",
        "A.8 Technologique",
        "Les besoins de capacité sont surveillés et ajustés en fonction de l'usage, "
        "afin d'éviter la saturation ou la dégradation du service. La capacité "
        "critique est revue à l'avance des pics prévisibles.",
        1.5,
        ["Suivi des indicateurs de charge", "Plan de capacité revu"],
        ["MA05-20-08"],
    ),
    (
        "A.8.7",
        "Protection contre les malwares",
        "A.8 Technologique",
        "Les systèmes sont protégés contre les logiciels malveillants par des "
        "contrôles proportionnés : filtrage, détection sur les postes et serveurs, "
        "gestion des supports amovibles, et capacité de restauration après infection.",
        2.5,
        [
            "Preuve de déploiement de l'antivirus / EDR",
            "Politique sur les supports amovibles",
            "Trace de détection traitée",
        ],
        ["MA05-20-06"],
    ),
    (
        "A.8.18",
        "Utilisation de programmes utilitaires privilégiés",
        "A.8 Technologique",
        "L'usage d'utilitaires capables de contourner les contrôles est limité, "
        "identifié et journalisé. Leur usage est restreint aux administrateurs et "
        "justifié par un besoin opérationnel.",
        1.5,
        [
            "Inventaire des utilitaires privilégiés",
            "Journalisation de leur usage",
            "Procédure d'autorisation d'usage",
        ],
        ["MA05-20-11"],
    ),
    (
        "A.8.19",
        "Installation de logiciels sur les systèmes en exploitation",
        "A.8 Technologique",
        "L'installation de logiciels est contrôlée par des procédures et une "
        "validation appropriées. Un logiciel non autorisé ne doit pas atteindre un "
        "environnement de production.",
        2.0,
        [
            "Procédure d'installation",
            "Inventaire des logiciels autorisés",
            "Preuve de blocage ou de détection d'une installation non autorisée",
        ],
        ["MA05-20-11"],
    ),
    (
        "A.8.27",
        "Principes d'architecture et d'ingénierie sécurisées",
        "A.8 Technologique",
        "Les systèmes sont conçus avec des principes de sécurité établis : "
        "cloisonnement des environnements, défense en profondeur, moindre privilège, "
        "validation des entrées et gestion sûre des erreurs.",
        2.5,
        [
            "Référentiel d'architecture sécurisée",
            "Preuve d'application sur un système récent",
            "Revue de conception",
        ],
        ["MA05-20-02", "MA09-08-06"],
    ),
    (
        "A.8.30",
        "Développement externalisé",
        "A.8 Technologique",
        "Le développement confié à des tiers est encadré : exigences de sécurité "
        "contractuelles, suivi de la qualité du code livré, droit d'audit et clauses "
        "de protection des données lorsque des données personnelles sont traitées.",
        2.0,
        [
            "Clause de sécurité dans le contrat de développement",
            "Preuve de revue du code livré",
            "Clause de sous-traitance au sens de l'article 23",
        ],
        ["MA05-20-09", "MA09-08-03"],
    ),
    (
        "A.8.31",
        "Séparation des environnements de développement, de test et de production",
        "A.8 Technologique",
        "Les environnements de développement, de test et de production sont séparés, "
        "et les données de production ne sont pas utilisées en test sans masquage. Une "
        "séparation insuffisante expose la production à un changement de test.",
        2.0,
        [
            "Schéma de séparation des environnements",
            "Preuve de non-utilisation des données réelles en test",
            "Contrôle d'accès par environnement",
        ],
        ["MA05-20-11", "MA09-08-06"],
    ),
]


def main() -> int:
    doc = yaml.safe_load(FRAMEWORK.read_text(encoding="utf-8"))
    controls = doc["controls"]
    by_ref = {c["ref"]: c for c in controls}

    added, skipped = 0, 0
    for ref, title, theme, objective, weight, evidence, maps_to in NEW_CONTROLS:
        if ref in by_ref:
            skipped += 1
            continue
        entry = {
            "id": ref,
            "title": title,
            "ref": ref,
            "theme": theme,
            "objective": objective,
            "weight": weight,
            "evidence": evidence,
        }
        if maps_to:
            entry["maps_to"] = maps_to
        controls.append(entry)
        by_ref[ref] = entry
        added += 1

    # Keep the file's existing ordering convention: sort by theme then numeric ref.
    def sort_key(c: dict) -> tuple:
        ref = c["ref"]
        theme, _, num = ref.partition(".")
        try:
            return (theme, int(num))
        except ValueError:
            return (theme, 0)

    controls.sort(key=sort_key)
    doc["controls"] = controls
    FRAMEWORK.write_text(
        yaml.safe_dump(doc, allow_unicode=True, sort_keys=False, width=100),
        encoding="utf-8",
    )

    total = len(controls)
    themes: dict[str, int] = {}
    for c in controls:
        themes[c["theme"]] = themes.get(c["theme"], 0) + 1

    print(f"added {added}, skipped {skipped} (already present)")
    print(f"total controls: {total}")
    for t, n in sorted(themes.items()):
        print(f"  {t}: {n}")

    expected = {
        "A.5 Organisationnel": 37,
        "A.6 Personnes": 8,
        "A.7 Physique": 14,
        "A.8 Technologique": 34,
    }
    ok = total == 93 and themes == expected
    print("MATCHES ISO/IEC 27001:2022 ANNEX A (93)" if ok else "!! MISMATCH")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
