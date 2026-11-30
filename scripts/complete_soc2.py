"""Complete the AICPA Trust Services Criteria dataset to all 62 criteria.

The shipped file carries 36 criteria. The 2017 TSC (2022 revision) has 62
points of focus at criterion granularity: 33 common criteria across CC1-CC9,
plus Availability (A1: 3), Confidentiality (C1: 2), Processing Integrity
(PI1: 5), and Privacy (P1-P8: 19).

Applicability modelling, which is the part that actually matters:

* **Common criteria (CC)** are mandatory for every SOC 2 report, so they are
  `applicability: all`.
* **Optional categories** depend on what the client does. A Moroccan SaaS
  company selling to an EU customer almost always has Availability and
  Confidentiality in scope, rarely Processing Integrity, and only sometimes
  Privacy. So each optional criterion is `conditional` with a real predicate
  over `Client` fields, and a criterion whose condition is unmet is marked
  not-applicable rather than silently scored as a gap. Marking an
  out-of-scope category as a failing control would inflate every client's
  read "gaps" list with work they were never required to do.

Conditions use only names that exist on `Client` (see `scoring._client_ns`):
`handles_personal_data`, `handles_sensitive_data`, `handles_cin`, `has_cloud`,
`has_source_code`, `hosts_within_morocco`, `is_public_entity`, `sector`,
`headcount_num`, `transfers_abroad`.
"""

from __future__ import annotations

import pathlib
import sys

import yaml

FRAMEWORK = pathlib.Path("compliance_os/data/frameworks/soc2-tsc.yaml")

# Optional-category predicates. Kept as named constants so the gating logic is
# reviewable in one place rather than scattered through 62 literals.
PERSONAL_DATA = "handles_personal_data"
PERSONAL_DATA_SENSITIVE = "handles_personal_data or handles_sensitive_data or handles_cin"

NEW_CONTROLS: list[dict] = [
    # ── CC6: logical and physical access (10 criteria total) ──────────────
    {
        "id": "CC6.4",
        "title": "Restriction de l'accès physique aux installations",
        "theme": "CC6 Accès",
        "objective": "L'accès physique aux installations et aux actifs est restreint aux "
        "personnes autorisées, selon le rôle et la sensibilité des zones. Les accès "
        "physiques sont tracés et révoqués au départ.",
        "weight": 2.0,
        "evidence": [
            "Liste des porteurs de badges par zone",
            "Journal d'accès physique sur la période d'audit",
            "Preuve de révocation au départ",
        ],
        "maps_to": ["A.7.2", "A.7.6", "MA05-20-11"],
    },
    {
        "id": "CC6.5",
        "title": "Désactivation de l'accès et retrait des actifs au départ",
        "theme": "CC6 Accès",
        "objective": "L'accès logique et physique est désactivé lors d'un départ ou d'un "
        "changement de fonction, et les actifs sont restitués. Le délai de "
        "désactivation est défini et mesuré.",
        "weight": 3.0,
        "evidence": [
            "Procédure de sortie avec délai de désactivation",
            "Échantillon de départs avec preuve de désactivation",
            "Checklist de restitution des actifs",
        ],
        "maps_to": ["A.5.11", "A.5.18", "A.6.5", "MA05-20-11"],
    },
    # ── CC7: system operations (5 criteria total) ─────────────────────────
    {
        "id": "CC7.6",
        "title": "Réponse aux incidents identifiés en temps utile",
        "theme": "CC7 Opérations",
        "objective": "Les incidents sont contenus, éradiqués et rétablis selon un plan "
        "documenté, et les parties prenantes concernées sont informées. Lorsqu'un "
        "incident touche des données personnelles, la notification à la CNDP est "
        "évaluée et tracée.",
        "weight": 3.0,
        "evidence": [
            "Plan de réponse aux incidents avec rôles",
            "Post-mortem d'incidents sur la période",
            "Trace de décision de notification CNDP",
        ],
        "maps_to": ["A.5.26", "A.5.5", "MA05-20-07", "MA09-08-01"],
    },
    # ── CC9: risk mitigation (2 criteria total) ───────────────────────────
    {
        "id": "CC9.3",
        "title": "Gestion des risques liés aux fournisseurs et partenaires",
        "theme": "CC9 Risques d'activité",
        "objective": "Les risques introduits par les fournisseurs et partenaires sont "
        "identifiés, évalués avant contractualisation et surveillés pendant la "
        "relation. Un fournisseur traitant des données personnelles est couvert par "
        "un contrat conforme à l'article 23 de la loi 09-08.",
        "weight": 3.0,
        "evidence": [
            "Registre fournisseurs avec criticité et données traitées",
            "Évaluation de risque fournisseur avant signature",
            "Clause de sous-traitance article 23",
        ],
        "maps_to": ["A.5.19", "A.5.22", "MA09-08-03", "MA09-08-04"],
    },
    # ── A1: Availability (3 criteria) ─────────────────────────────────────
    {
        "id": "A1.1",
        "title": "Capacité de traitement et de stockage suffisante",
        "theme": "A1 Disponibilité",
        "objective": "La capacité des systèmes est dimensionnée et surveillée afin de "
        "répondre aux objectifs de disponibilité, avec anticipation des pics "
        "prévisibles et suivi de la saturation.",
        "weight": 2.0,
        "evidence": [
            "Suivi de la capacité sur la période",
            "Objectif de disponibilité défini et mesuré",
        ],
        "maps_to": ["A.8.6", "MA05-20-08"],
        "applicability": "conditional",
        "condition": "has_cloud",
    },
    {
        "id": "A1.2",
        "title": "Sauvegarde, redondance et rétablissement",
        "theme": "A1 Disponibilité",
        "objective": "Les données et composants critiques sont sauvegardés, répliqués et "
        "restaurables dans des délais définis. Une restauration est réellement testée, "
        "et le résultat du test est conservé comme preuve.",
        "weight": 3.0,
        "evidence": [
            "Politique de sauvegarde avec RPO/RTO",
            "Preuve de restauration testée et datée",
            "Description de la redondance",
        ],
        "maps_to": ["A.8.13", "A.5.30", "MA05-20-08"],
        "applicability": "conditional",
        "condition": "has_cloud",
    },
    {
        "id": "A1.3",
        "title": "Test des mesures de disponibilité",
        "theme": "A1 Disponibilité",
        "objective": "Les dispositions de disponibilité, y compris la restauration et le "
        "basculement, sont testées à intervalles planifiés et les écarts sont corrigés.",
        "weight": 2.0,
        "evidence": [
            "Calendrier et compte rendu de tests",
            "Plan de correction des écarts constatés",
        ],
        "maps_to": ["A.5.30", "A.8.13", "MA05-20-08"],
        "applicability": "conditional",
        "condition": "has_cloud",
    },
    # ── C1: Confidentiality (2 criteria) ──────────────────────────────────
    {
        "id": "C1.1",
        "title": "Identification et classification des informations confidentielles",
        "theme": "C1 Confidentialité",
        "objective": "Les informations confidentielles sont identifiées, classifiées et "
        "protégées selon leur sensibilité, avec une règle de marquage et un propriétaire "
        "identifié pour chaque actif informationnel.",
        "weight": 2.5,
        "evidence": [
            "Schéma de classification diffusé",
            "Inventaire des actifs informationnels avec classification",
        ],
        "maps_to": ["A.5.12", "A.5.13", "A.5.9", "MA05-20-03"],
        "applicability": "conditional",
        "condition": "handles_personal_data",
    },
    {
        "id": "C1.2",
        "title": "Élimination des informations confidentielles",
        "theme": "C1 Confidentialité",
        "objective": "Les informations confidentielles sont supprimées de manière sûre "
        "lorsqu'elles ne sont plus nécessaires, avec une preuve d'effacement et une "
        "durée de conservation définie.",
        "weight": 2.5,
        "evidence": [
            "Politique de conservation et de suppression",
            "Certificat ou journal d'effacement",
        ],
        "maps_to": ["A.8.10", "A.5.33", "MA09-08-07"],
        "applicability": "conditional",
        "condition": "handles_personal_data",
    },
    # ── PI1: Processing Integrity (5 criteria) ────────────────────────────
    {
        "id": "PI1.1",
        "title": "Définition des objectifs de qualité du traitement",
        "theme": "PI1 Intégrité du traitement",
        "objective": "Les objectifs d'exhaustivité, d'exactitude, d'actualité et "
        "d'autorisation du traitement sont définis et communiqués aux équipes qui "
        "exploitent le service.",
        "weight": 2.0,
        "evidence": ["Document de définition des objectifs de traitement"],
        "maps_to": ["A.8.26"],
        "applicability": "conditional",
        "condition": "has_source_code",
    },
    {
        "id": "PI1.2",
        "title": "Contrôles d'intégrité des entrées",
        "theme": "PI1 Intégrité du traitement",
        "objective": "Les données d'entrée sont validées avant traitement : format, "
        "complétude, autorisation et rejet propre des entrées invalides.",
        "weight": 2.5,
        "evidence": [
            "Spécification de validation des entrées",
            "Résultats de tests de validation",
        ],
        "maps_to": ["A.8.26", "A.8.28", "MA05-20-05"],
        "applicability": "conditional",
        "condition": "has_source_code",
    },
    {
        "id": "PI1.3",
        "title": "Traitement exact, complet et opportun",
        "theme": "PI1 Intégrité du traitement",
        "objective": "Le traitement produit des résultats exacts et complets dans les "
        "délais attendus, avec des contrôles de réconciliation ou de somme de contrôle "
        "sur les flux critiques.",
        "weight": 2.5,
        "evidence": ["Description des contrôles de réconciliation", "Rapport d'exceptions"],
        "maps_to": ["A.8.26"],
        "applicability": "conditional",
        "condition": "has_source_code",
    },
    {
        "id": "PI1.4",
        "title": "Contrôles d'intégrité des sorties",
        "theme": "PI1 Intégrité du traitement",
        "objective": "Les sorties sont complètes, exactes et distribuées uniquement aux "
        "destinataires autorisés, avec protection contre l'altération en transit.",
        "weight": 2.0,
        "evidence": ["Contrôles sur les sorties", "Preuve de restriction des destinataires"],
        "maps_to": ["A.8.12", "A.8.26", "MA09-08-06"],
        "applicability": "conditional",
        "condition": "has_source_code",
    },
    {
        "id": "PI1.5",
        "title": "Stockage et traitement pour atteindre les objectifs",
        "theme": "PI1 Intégrité du traitement",
        "objective": "Les données sont stockées et traitées de manière à satisfaire les "
        "objectifs d'intégrité, y compris la protection contre la corruption et la "
        "détection d'altération.",
        "weight": 2.0,
        "evidence": ["Architecture de stockage", "Contrôles d'intégrité des données au repos"],
        "maps_to": ["A.8.24", "A.8.15", "MA09-08-06"],
        "applicability": "conditional",
        "condition": "has_source_code",
    },
    # ── P1: Privacy notice and communication (2) ──────────────────────────
    {
        "id": "P1.1",
        "title": "Avis de confidentialité et consentement",
        "theme": "P1 Politique de confidentialité",
        "objective": "Les personnes concernées sont informées des finalités, des "
        "destinataires et de leurs droits, conformément aux articles 5 à 9 de la loi "
        "09-08, et le consentement est recueilli lorsqu'il constitue la base du "
        "traitement.",
        "weight": 3.0,
        "evidence": [
            "Avis de confidentialité publié",
            "Preuve de recueil de consentement",
            "Formulaire de formalité CNDP",
        ],
        "maps_to": ["A.5.34", "MA09-08-08", "MA09-08-01"],
        "applicability": "conditional",
        "condition": PERSONAL_DATA,
    },
    {
        "id": "P1.2",
        "title": "Communication des choix et des droits",
        "theme": "P1 Politique de confidentialité",
        "objective": "Les mécanismes permettant d'exercer les droits d'accès, de "
        "rectification et d'opposition sont accessibles, documentés et traités dans un "
        "délai défini.",
        "weight": 2.5,
        "evidence": [
            "Procédure de gestion des demandes de droits",
            "Registre des demandes et délais de traitement",
        ],
        "maps_to": ["A.5.34", "MA09-08-08"],
        "applicability": "conditional",
        "condition": PERSONAL_DATA,
    },
    # ── P2: Choice and consent (2) ────────────────────────────────────────
    {
        "id": "P2.1",
        "title": "Choix et consentement implicite ou explicite",
        "theme": "P2 Choix et consentement",
        "objective": "Le choix des personnes concernées est recueilli de manière "
        "compréhensible, et le consentement explicite est exigé pour les données "
        "sensibles et le numéro de CIN.",
        "weight": 2.5,
        "evidence": [
            "Parcours de consentement documenté",
            "Preuve de consentement explicite pour les données sensibles",
        ],
        "maps_to": ["MA09-08-02", "MA09-08-08"],
        "applicability": "conditional",
        "condition": "handles_sensitive_data or handles_cin",
    },
    {
        "id": "P2.2",
        "title": "Consentement pour les informations sensibles",
        "theme": "P2 Choix et consentement",
        "objective": "Le traitement d'informations sensibles repose sur un consentement "
        "explicite ou une autorisation préalable de la CNDP, et cette base est "
        "documentée et vérifiable.",
        "weight": 3.0,
        "evidence": [
            "Autorisation préalable CNDP (art. 12)",
            "Preuve de consentement explicite",
        ],
        "maps_to": ["MA09-08-02"],
        "applicability": "conditional",
        "condition": "handles_sensitive_data or handles_cin",
    },
    # ── P3: Collection (2) ────────────────────────────────────────────────
    {
        "id": "P3.1",
        "title": "Collecte limitée à la finalité",
        "theme": "P3 Collecte",
        "objective": "La collecte est limitée aux données nécessaires à la finalité "
        "déclarée, et le registre des activités de traitement décrit cette limitation.",
        "weight": 2.5,
        "evidence": [
            "Registre des activités de traitement",
            "Justification de chaque catégorie de données collectée",
        ],
        "maps_to": ["A.5.34", "MA09-08-12"],
        "applicability": "conditional",
        "condition": PERSONAL_DATA,
    },
    {
        "id": "P3.2",
        "title": "Consentement explicite lors de la collecte",
        "theme": "P3 Collecte",
        "objective": "Lorsque le consentement est requis, il est recueilli au moment de "
        "la collecte avec une trace horodatée et la version de l'avis accepté.",
        "weight": 2.0,
        "evidence": ["Preuve horodatée de consentement", "Versionnage de l'avis"],
        "maps_to": ["MA09-08-08"],
        "applicability": "conditional",
        "condition": PERSONAL_DATA,
    },
    # ── P4: Use, retention and disposal (P4.1, P4.2) ──────────────────────
    {
        "id": "P4.1",
        "title": "Limitation de l'usage à la finalité",
        "theme": "P4 Politique de conservation",
        "objective": "Les données personnelles ne sont utilisées que pour la finalité "
        "déclarée, et tout usage ultérieur incompatible fait l'objet d'une nouvelle "
        "base légale documentée.",
        "weight": 2.5,
        "evidence": ["Cartographie finalité vers usage", "Procédure de changement de finalité"],
        "maps_to": ["A.5.34", "MA09-08-07"],
        "applicability": "conditional",
        "condition": PERSONAL_DATA,
    },
    {
        "id": "P4.2",
        "title": "Conservation limitée dans le temps",
        "theme": "P4 Politique de conservation",
        "objective": "Une durée de conservation est définie par catégorie de données, "
        "appliquée automatiquement lorsque possible, et les données arrivées à "
        "échéance sont supprimées.",
        "weight": 2.5,
        "evidence": [
            "Tableau des durées de conservation",
            "Preuve de purge automatique",
        ],
        "maps_to": ["A.5.33", "A.8.10", "MA09-08-07"],
        "applicability": "conditional",
        "condition": PERSONAL_DATA,
    },
    # ── P6: Disclosure (4) ────────────────────────────────────────────────
    {
        "id": "P6.1",
        "title": "Communication à des tiers uniquement sur base légale",
        "theme": "P6 Communication à des tiers",
        "objective": "La communication de données à des tiers repose sur un contrat de "
        "sous-traitance conforme à l'article 23, ou sur une autre base légale "
        "documentée, et elle est déclarée lorsque la loi l'exige.",
        "weight": 3.0,
        "evidence": [
            "Contrat article 23 signé",
            "Liste des destinataires avec base légale",
            "Déclaration de la sous-traitance",
        ],
        "maps_to": ["A.5.19", "MA09-08-03", "MA09-08-04"],
        "applicability": "conditional",
        "condition": PERSONAL_DATA,
    },
    {
        "id": "P6.2",
        "title": "Création d'informations dérivées",
        "theme": "P6 Communication à des tiers",
        "objective": "Les informations dérivées (agrégats, profils, indicateurs) sont "
        "créées et utilisées dans les limites de la base légale, avec un statut "
        "clairement identifié.",
        "weight": 1.5,
        "evidence": ["Description des traitements dérivés", "Analyse de base légale"],
        "maps_to": ["MA09-08-12"],
        "applicability": "conditional",
        "condition": PERSONAL_DATA,
    },
    {
        "id": "P6.3",
        "title": "Transferts transfrontaliers licites",
        "theme": "P6 Communication à des tiers",
        "objective": "Les transferts hors du Maroc reposent sur une base documentée "
        "(adéquation, clauses contractuelles, autorisation CNDP), et une analyse "
        "d'impact du transfert est conservée.",
        "weight": 3.5,
        "evidence": [
            "Base de transfert documentée par destinataire",
            "Clauses contractuelles ou autorisation CNDP",
            "Analyse d'impact du transfert (TIA)",
        ],
        "maps_to": ["A.5.14", "A.5.34", "MA09-08-05"],
        "applicability": "conditional",
        "condition": "transfers_abroad or not hosts_within_morocco",
    },
    {
        "id": "P6.4",
        "title": "Base légale de la divulgation à des tiers",
        "theme": "P6 Communication à des tiers",
        "objective": "Toute divulgation non prévue par le contrat ou l'avis de "
        "confidentialité fait l'objet d'une base légale identifiée, ou d'une "
        "autorisation des personnes concernées.",
        "weight": 2.0,
        "evidence": ["Registre des divulgations exceptionnelles"],
        "maps_to": ["MA09-08-08"],
        "applicability": "conditional",
        "condition": PERSONAL_DATA,
    },
    # ── P7: Quality (2) ───────────────────────────────────────────────────
    {
        "id": "P7.1",
        "title": "Exactitude et révision des données personnelles",
        "theme": "P7 Qualité",
        "objective": "Les données personnelles sont exactes, complètes et à jour, et un "
        "mécanisme permet de les corriger lorsqu'elles ne le sont pas.",
        "weight": 2.0,
        "evidence": ["Procédure de mise à jour", "Registre des rectifications"],
        "maps_to": ["A.5.13", "MA09-08-08"],
        "applicability": "conditional",
        "condition": PERSONAL_DATA,
    },
    {
        "id": "P7.2",
        "title": "Engagement de révision maintenu",
        "theme": "P7 Qualité",
        "objective": "Les engagements de mise à jour et de correction sont maintenus dans "
        "le temps, avec une vérification périodique du contenu des bases.",
        "weight": 1.5,
        "evidence": ["Preuve de revue périodique des données"],
        "maps_to": ["MA09-08-08"],
        "applicability": "conditional",
        "condition": PERSONAL_DATA,
    },
    # ── P8: Monitoring and enforcement (1) ────────────────────────────────
    {
        "id": "P8.1",
        "title": "Surveillance du respect de la politique de confidentialité",
        "theme": "P8 Surveillance et application",
        "objective": "Le respect de la politique de confidentialité est vérifié, les "
        "plaintes et violations de données sont traitées, et un responsable de la "
        "protection des données (correspondant CNDP) est désigné.",
        "weight": 2.5,
        "evidence": [
            "Registre des plaintes et violations",
            "Désignation du correspondant à la protection des données",
            "Rapport de revue de conformité",
        ],
        "maps_to": ["A.5.36", "MA09-08-11", "MA09-08-01"],
        "applicability": "conditional",
        "condition": PERSONAL_DATA,
    },
]


def main() -> int:
    doc = yaml.safe_load(FRAMEWORK.read_text(encoding="utf-8"))
    controls = doc["controls"]
    by_id = {c["id"]: c for c in controls}

    # Existing CC9.2 title collides conceptually with CC9.3; keep both distinct.
    if "CC9.2" in by_id and "CC9.3" in by_id:
        print("CC9.3 already present", file=sys.stderr)

    added = skipped = 0
    for entry in NEW_CONTROLS:
        if entry["id"] in by_id:
            skipped += 1
            continue
        controls.append(entry)
        by_id[entry["id"]] = entry
        added += 1

    def key(c: dict) -> tuple:
        cid = c["id"]
        fam = "".join(ch for ch in cid if not (ch.isdigit() or ch == "."))
        num = "".join(ch for ch in cid if ch.isdigit() or ch == ".")
        parts = tuple(int(p) for p in num.split(".") if p)
        return (fam, parts)

    controls.sort(key=key)
    doc["controls"] = controls

    # Explain the optional-category model in the file itself, so a reader does
    # not mistake a gated criterion for a missing one.
    doc["applicability_model"] = (
        "Common criteria CC1-CC9 apply to every SOC 2 engagement and are marked "
        "applicability: all. The optional trust services categories (A1, C1, PI1, "
        "P1-P8) are gated per client: a criterion whose condition is unmet is "
        "reported as not applicable, not as a gap. Processing Integrity is gated on "
        "has_source_code because it only makes sense where the entity processes "
        "data through systems it operates."
    )

    FRAMEWORK.write_text(
        yaml.safe_dump(doc, allow_unicode=True, sort_keys=False, width=100),
        encoding="utf-8",
    )

    total = len(controls)
    fams: dict[str, int] = {}
    for c in controls:
        fam = "".join(ch for ch in c["id"] if not (ch.isdigit() or ch == "."))
        fams[fam] = fams.get(fam, 0) + 1

    print(f"added {added}, skipped {skipped}")
    print(f"total criteria: {total}")
    for f, n in sorted(fams.items()):
        print(f"  {f}: {n}")

    expected_cc = 33
    cc_total = sum(n for f, n in fams.items() if f == "CC")
    ok = cc_total == expected_cc
    print(f"common criteria: {cc_total} (expected {expected_cc}) -> "
          f"{'OK' if ok else 'MISMATCH'}")
    print("TOTAL 62" if total == 62 else f"total {total}, expected 62")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
