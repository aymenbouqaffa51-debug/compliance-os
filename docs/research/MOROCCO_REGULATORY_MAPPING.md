# Morocco regulatory mapping — verified sources and applicability

**Status: RESEARCH COMPLETE for structure; LEGAL REVIEW REQUIRED before any
customer-facing compliance claim.**

**Date of research:** 2026-11-23
**Author:** engineering, not counsel

---

## What this document is, and what it is not

This document records **what the primary and official-adjacent sources actually say**,
with the exact instrument, version and date, so that controls can be mapped to real
requirements rather than to plausible-sounding ones.

It is **not** a legal opinion. It does not determine whether *your* organisation is in
scope. Applicability depends on your legal form, sector, whether you operate an
Infrastructure of Vital Importance, and whether you are a processor or a controller.
Those are legal questions for Moroccan counsel or the competent regulator.

Every control in this document is labelled with its **instrument class**, because
conflating them is the single most common error in Moroccan compliance marketing:

| Class | Meaning | Can we call it a legal obligation? |
|---|---|---|
| `BINDING_LAW` | Law or decree in force | Yes, for entities within its scope |
| `BINDING_DIRECTIVE` | Regulator directive binding on supervised entities | Yes, for supervised entities only |
| `NATIONAL_FRAMEWORK` | DNSSI — circulated by the Head of Government | Only as the instrument says; see §4 |
| `SECTORAL` | BAM / ACAPS / ANRT requirements | Yes, for the supervised population only |
| `VOLUNTARY_STANDARD` | ISO 27001, SOC 2 | **No — never** |

---

## 1. Law 09-08 — personal data protection

**Instrument:** Loi n° 09-08 relative à la protection des personnes physiques à
l'égard du traitement des données à caractère personnel
**Promulgated:** 18 February 2009
**Published:** Bulletin Officiel n° 5714 du 05-03-2009
**Regulator:** CNDP (Commission Nationale de contrôle de la protection des Données à
Caractère Personnel)
**Source:** https://www.cndp.ma/ (accessed 2026-11-23); specifically
https://www.cndp.ma/formalites/ , https://www.cndp.ma/conditions/ ,
https://www.cndp.ma/traitement-des-donnees-personnelles-au-maroc/ ,
https://www.cndp.ma/notifier-une-declaration-type-de-declaration-formulaires/
**Class:** `BINDING_LAW`

### Territorial scope — the point most summaries get wrong

CNDP states that **all processing where the controller or the processing means are
located on Moroccan territory** must comply, **whether the controller is a Moroccan
body or a foreign principal** (subcontracting, offshoring, etc.). This means a French
company processing Moroccan residents' data through a Moroccan processor is in scope
of the Moroccan law, not only the EU one.

Verbatim from the CNDP page: *« Tous les traitements dont les responsables ou les
moyens de traitement sont situés sur le territoire marocain, qu'ils soient propriété
d'un organisme marocain ou d'un donneur d'ordre étranger — sous-traitance,
délocalisation, etc. —, sont tenus de se conformer à la loi 09-08 »*

### The two regimes: declaration vs prior authorisation

**Declaration (déclaration préalable)** is the default. All processing must be
declared except processing that is out of scope, exempt, or subject to prior
authorisation. Forms: F211 (normal declaration) or F214 (simplified declaration).
CNDP issues the receipt within **24 hours** and notifies within **8 days** if it
reclassifies the processing as requiring authorisation.

**Prior authorisation** is required when processing concerns (CNDP, verbatim list):

1. **sensitive data** — racial or ethnic origin, political opinion, religious or
   philosophical conviction, trade-union membership, health data including genetic data;
2. use of personal data **for purposes other than those for which it was collected**;
3. **genetic data**, except processing by health personnel for medical purposes;
4. data on **offences, convictions or security measures**, except processing by
   legal auxiliaries;
5. data containing the person's **national identity card number (CIN)**;
6. **interconnection of files** belonging to one or more legal persons managing a
   public service with different public-interest purposes, or interconnection of files
   belonging to other legal persons with different principal purposes.

**Exemption from authorisation:** processing by a non-profit association or grouping
of a religious, philosophical, political, trade-union, cultural or sporting character
(Article 12-1-a of Law 09-08).

### Controller duties recorded by CNDP

Purpose limitation (a change of purpose requires **prior authorisation**);
proportionality; data quality; **storage limitation** (data must be destroyed at the
end of the retention period; keeping it for statistical or historical purposes
requires **express authorisation from CNDP**); and enabling data-subject rights.

### Controls

| ID | Requirement | Instrument | Evidence required | Class |
|---|---|---|---|---|
| `MA09-08-01` | Prior formality completed (declaration or authorisation) | Art. 18–20, Loi 09-08 | CNDP receipt (récépissé) or authorisation decision, per processing | BINDING_LAW |
| `MA09-08-02` | Prior authorisation obtained for sensitive data or CIN | Art. 12, Loi 09-08 (CNDP list) | CNDP authorisation decision naming the processing | BINDING_LAW |
| `MA09-08-03` | Written processor contract | Art. 23, Loi 09-08 | Signed contract with confidentiality and instruction clauses | BINDING_LAW |
| `MA09-08-04` | Subcontracting notified by the controller | Art. 23, Loi 09-08 | Notification record naming the processor | BINDING_LAW |
| `MA09-08-05` | Cross-border transfer basis documented | Art. 43 et seq., Loi 09-08 | Transfer basis with CNDP position where required | BINDING_LAW |
| `MA09-08-06` | Appropriate security measures, controller and processor | Art. 24, Loi 09-08 | Technical and organisational measures with a test date | BINDING_LAW |
| `MA09-08-07` | Determined retention period respected | CNDP conditions page | Retention schedule plus evidence of destruction | BINDING_LAW |
| `MA09-08-08` | Data-subject information and rights | Art. 5–7, Loi 09-08 | Notice text, rights request procedure, handling log | BINDING_LAW |
| `MA09-08-09` | Confidentiality and professional secrecy | Art. 25, Loi 09-08 | Confidentiality undertakings, access restriction evidence | BINDING_LAW |
| `MA09-08-10` | National register and transparency | Art. 30, Loi 09-08 | Register entry | BINDING_LAW |
| `MA09-08-11` | Data-protection correspondent designated | Art. 31, Loi 09-08 | Designation letter | BINDING_LAW |
| `MA09-08-12` | Register of processing activities | Art. 10, Loi 09-08 | Current register, dated | BINDING_LAW |

**Legal-review flags for counsel:**
- Article numbers above are the commonly cited ones; the CNDP pages describe the
  *content* authoritatively but not always the article. Counsel should confirm each
  article reference against the BO text of 05-03-2009.
- Whether a SaaS security platform itself needs authorisation for processing CIN
  depends on whether customer data includes CIN numbers — this must be assessed per
  deployment, not assumed.

---

## 2. Law 05-20 — cybersecurity

**Instrument:** Loi n° 05-20 relative à la cybersécurité
**Promulgated:** dahir n° 1-20-69 du 25 juillet 2020
**Implementing decree:** Décret n° 2-21-406 du 15 juillet 2021 (BO n° 7028 du 07-10-2021,
p. 1921)
**Authority:** DGSSI (Direction Générale de la Sécurité des Systèmes d'Information),
designated *autorité nationale de la cybersécurité* by Article premier of the decree
**Sources:**
- Law text structure: https://madda.ma/fr/loi-05-20 (accessed 2026-11-23)
- Decree text: https://adala.justice.gov.ma/ (PDF of Décret 2-21-406, accessed 2026-11-23)
- DGSSI English presentation note:
  https://dgssi.gov.ma/sites/default/files/legislative/brochure/2022-10/presentation_note_of_the_law_n_deg_05-20_on_cybersecurity_-_english_version.pdf
**Class:** `BINDING_LAW`

### Scope — Article premier defines FOUR distinct populations

This is the critical distinction that is routinely collapsed into "all Moroccan
companies", which is wrong. Article premier fixes the scope as:

1. information systems of **State administrations, territorial collectivities, public
   establishments and enterprises, and any other legal person of public law** —
   designated **«entité»**;
2. **infrastructures d'importance vitale** (IIV);
3. **operators**: public telecommunications network operators, internet access
   providers, **cybersecurity service providers**, digital service providers, and
   internet platform publishers — designated **«opérateur»**;
4. the national cybersecurity governance framework;
5. the collaboration and information-exchange framework between the national
   authority and State services handling offences against automated data processing
   systems.

**Consequence for us, stated plainly:** a private company that is *not* a public
entity, *not* an IIV, and *not* one of the listed operator categories is **outside the
scope of Law 05-20's entity obligations**. Telling such a company it is "legally
required" by Law 05-20 would be false.

**However**, note that "prestataires de services de cybersécurité" (cybersecurity
service providers) is an enumerated operator category. **A Moroccan compliance and
security SaaS may fall into that category.** This is a legal determination about our
own business and must be resolved with counsel before we describe our own status.

### Article 49 — the criminal-penalty provision

Law 05-20 contains a provision (commonly cited as Article 49) attaching penalties to
the unqualified provision of certain cybersecurity services. The repository enforces a
vocabulary guard (`tests/test_vocabulary_lint.py`) that blocks shipped strings from
claiming KratoSsec performs regulated cybersecurity services or certifies clients —
because that claim would be the exposure. **This guard is the reason the product says
"readiness assessment" and never "audit" or "certification".**

**Legal-review flags:**
- Confirm the exact article number and wording of the penalty provision from the BO
  text before citing it externally.
- Obtain a written position on whether KratoSsec's own activities constitute
  "prestataire de services de cybersécurité" under Article premier(3).

### Controls

| ID | Requirement | Instrument | Class |
|---|---|---|---|
| `MA05-20-01` | Information-system security policy (PSSI) | Loi 05-20 + DNSSI ch. 1 | BINDING_LAW (public/IIV) |
| `MA05-20-02` | Risk analysis and treatment | Loi 05-20 + DNSSI | BINDING_LAW (public/IIV) |
| `MA05-20-03` | Classification of assets and data | DNSSI ch. "Gestion des actifs informationnels" | NATIONAL_FRAMEWORK |
| `MA05-20-04` | Designation of a security officer (RSSI) | DNSSI ch. "Organisation de la sécurité" | NATIONAL_FRAMEWORK |
| `MA05-20-05` | Assessment of systems exposing digital services before production | Loi 05-20 | BINDING_LAW (public/IIV) |
| `MA05-20-06` | Detection, supervision and logging | DNSSI ch. 6.8 / supervision | NATIONAL_FRAMEWORK |
| `MA05-20-07` | Incident management and reporting | Loi 05-20 + DNSSI | BINDING_LAW (notification to authority) |
| `MA05-20-08` | Tested business-continuity and recovery plan | DNSSI ch. continuité | NATIONAL_FRAMEWORK |
| `MA05-20-09` | Reversibility and exit from an outsourcing relationship | Loi 05-20 cloud decree | BINDING_LAW |
| `MA05-20-10` | Hosting of sensitive data on national territory | Loi 05-20 + cloud decree | BINDING_LAW |
| `MA05-20-11` | Access and authorisation management | DNSSI ch. "Contrôle d'accès" | NATIONAL_FRAMEWORK |
| `MA05-20-12` | Network and interconnection security | DNSSI ch. 6.5 | NATIONAL_FRAMEWORK |

---

## 3. DNSSI — the national directive

**Instrument:** Directive Nationale de la Sécurité des Systèmes d'Information
**Current version: 2.0, dated 12 January 2023**
**Disseminated by:** Circulaire du Chef du Gouvernement n° 02/2023 du 12 janvier 2023
**Superseded:** version 1.0 of 10 March 2014 (circulaire n° 3/2014)
**Structure:** 14 chapters, 31 objectives, **104 rules**
**Published population (per the directive's own front matter):**
- Administrations de l'État
- Collectivités territoriales
- Établissements et entreprises publics
- Personnes morales de droit public
- Infrastructures d'importance vitale
**Sources:**
- Directive text (v2.0 front matter and table of contents), accessed 2026-11-23 via
  a hosted copy: https://www.legalflash-doc.com/ws/ged/public/Cg4vEcyOpBFmr3rM
- Chapter/objective/rule counts corroborated by two independent secondary sources
  describing the DGSSI self-assessment workbook; treated as **medium confidence** and
  flagged for verification against the official DGSSI PDF
**Class:** `NATIONAL_FRAMEWORK`

### Chapters recorded from the directive's own table of contents

1. Politique de sécurité des systèmes d'information
2. Organisation de la sécurité des systèmes d'information (incl. télétravail)
3. Sécurité des ressources humaines (avant / après embauche / rupture)
4. Gestion des actifs informationnels (responsabilités, classification, supports et
   appareils mobiles)
5. Contrôle d'accès (exigences métier, gestion de l'accès utilisateur, accès aux
   systèmes et applications)
6. Cryptographie (mesures cryptographiques)
7. Sécurité physique et environnementale
8. Sécurité de l'exploitation (sauvegardes, supervision, protection contre les codes
   malveillants, gestion des vulnérabilités techniques)
9. Gestion des incidents
10. Gestion de la continuité d'activité
11. Acquisition, développement et maintenance (exigences de sécurité, mesures
    cryptographiques, sécurité des fichiers système)
12. Relations avec les fournisseurs / tiers
13. Conformité et audit
14. … (list continues in the official PDF; the hosted copy's TOC was truncated at the
    point of access)

**Honesty note:** I have the chapter list and the structure counts from the directive's
own front matter and from secondary sources. I do **not** have the full 104 rule texts.
Mapping individual controls to specific DNSSI rule numbers therefore remains
**unverified** and is not claimed below.

### Applicability to private companies — the nuance that matters

The directive's published population is public bodies and IIV. A private company that
is none of those is **not** directly bound by the DNSSI. It may still be bound
*contractually* — for example as a processor or subcontractor to a public entity or an
IIV, where the DNSSI obligations flow down through the contract.

**This is the distinction the product must present honestly:** "the DNSSI applies to
you by contract, because you are a processor to an in-scope entity" is a very
different statement from "the DNSSI applies to you by law". Both can be true; they are
not the same, and the evidence differs.

---

## 4. Bank Al-Maghrib — sectoral requirements

**Correction to a widely repeated error, including in my own earlier work:** the BAM
cybersecurity instrument that mandates penetration testing is
**Directive n° 3/W/2016**, not "1/W/2018". Directive 3/W/2016 was issued
10 June 2016 and is titled *« Directive fixant les règles minimales à observer par les
établissements de crédit pour réaliser les tests d'intrusion des systèmes
d'information »*.

**Sources:**
- BAM official news page announcing the directive:
  https://www.bkam.ma/Actualites/2016/Directive-fixant-les-regles-minimales-a-observer-par-les-etablissements-de-credit-pour-realiser-les-tests-d-intrusion-des-systemes-d-information
  (accessed 2026-11-23)
- DGSSI page on banking-sector cybersecurity, confirming BAM's supervisory direction
  collaborates with DGSSI:
  https://www.dgssi.gov.ma/fr/actualités/la-cybersecurite-dans-le-secteur-bancaire/
**Class:** `SECTORAL`

### What the directive requires (as reported)

A risk-based penetration-testing programme run **annually**, with **externally exposed
systems tested more than once a year and after any significant change**; an annual
test programme; a mapping of information-system risk; and coverage of outsourcing and
cloud arrangements.

**Honesty note:** the specific frequency and scope claims come from secondary sources
summarising the directive, not from the directive's own text, which I could not fetch
in full. **Confidence: medium.** Do not cite these frequencies to a customer until the
directive text is obtained from BAM.

### Two-tier framework

A Moroccan credit institution is subject to **both** the national framework (Law 05-20
/ DNSSI, where it is an IIV) **and** the sectoral framework (BAM). Compliance with one
does not satisfy the other. For insurers, the sectoral regulator is ACAPS instead.

### Applicability

**Credit institutions and payment institutions supervised by Bank Al-Maghrib only.**
A generic SaaS company is not bound by 3/W/2016. Offering a "BAM compliance" package
to a non-bank would be a false claim.

---

## 5. Applicability assessment — the product behaviour this implies

The product must ask, and record, the following before asserting any Moroccan
obligation. **This is an assessment questionnaire, not an automatic legal conclusion.**

| Question | Why it changes the answer |
|---|---|
| What is your legal form? | Public entity → Law 05-20 entity obligations; private → generally not |
| Are you an Infrastructure of Vital Importance (IIV)? | IIV → Law 05-20 + DNSSI directly |
| Are you a telecom operator, ISP, cybersecurity service provider, digital service provider, or platform publisher? | These are enumerated `opérateur` categories in Art. 1 |
| Are you supervised by Bank Al-Maghrib / ACAPS / ANRT? | Adds the sectoral tier |
| Are you a processor or subcontractor to an in-scope entity? | DNSSI/05-20 may apply **by contract**, not by law |
| Do you process personal data with controller or means in Morocco? | Law 09-08 applies regardless of your nationality |
| Do you process sensitive data or CIN numbers? | Switches 09-08 from declaration to **prior authorisation** |
| Do you transfer data outside Morocco? | Art. 43 conditions apply |
| Where is data hosted? | Loi 05-20 sensitive-data hosting requirement (MA05-20-10) |

**Product rule, enforced in code:** an applicability answer produces a **review state**,
never a legal conclusion. A customer's answers select which packs are *relevant*; a
human confirms. The `disclaimer` field on each framework states this, and the product
must never render "compliant with Moroccan law" from a questionnaire.

---

## 6. Unresolved — requires Moroccan counsel or the regulator

1. **Exact article numbers** in Law 09-08 for each duty, against the BO n° 5714 text.
2. **Article 49 of Law 05-20** — precise wording and the scope of the penalty for
   unqualified cybersecurity-service provision.
3. **Our own status** as a possible `prestataire de services de cybersécurité` under
   Article premier(3) of Law 05-20.
4. **Full DNSSI v2.0 rule texts** (104 rules) to map controls to specific rule numbers.
5. **BAM Directive 3/W/2016 full text** — frequencies, scope, and reporting duties.
6. **The cloud decree** referenced under Law 05-20 for public entities and IIV using
   cloud providers: its conditions on sensitive data and reversibility.
7. **Cross-border transfer conditions** under Law 09-08 for each of: the AI provider,
   the email provider, and support-access paths — and whether an adequacy decision or
   CNDP authorisation is needed for each destination country.
8. **Whether ACAPS has issued an equivalent directive** for insurers.

---

## 7. How the product uses this

- `compliance_os/data/frameworks/loi-05-20.yaml` (12 controls) and
  `loi-09-08.yaml` (12 controls) carry these IDs.
- Every automated check that maps to a Moroccan control does so through
  `maps_to:` in `compliance_os/data/checks/*.yaml`, and a test
  (`tests/test_check_catalog.py`) **fails the build** if a `maps_to` reference does not
  resolve to a real control. That test exists because an invented ID
  (`MA05-20-19`) shipped in a draft and looked plausible.
- Each framework's YAML carries a `disclaimer` naming the legal-review requirement.
- The vocabulary lint blocks the product from describing itself as performing
  regulated cybersecurity services or issuing certifications.

**Nothing in this document authorises a customer-facing statement that an organisation
"complies with Moroccan law".** It authorises the product to say: "these are the
requirements recorded from these instruments, here is the evidence you have, and here
is what a reviewer must confirm."
