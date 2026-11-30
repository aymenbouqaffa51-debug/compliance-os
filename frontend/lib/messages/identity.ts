/**
 * Enterprise identity settings (`/settings/sso`).
 *
 * WHY THIS MODULE EXISTS AT ALL
 * The backend has shipped OIDC, SAML 2.0 and SCIM 2.0 since 7.2.0 — 18 routes
 * under `/api/sso/*` and `/api/identity/*`, with signed-assertion validation,
 * PKCE, JWKS rotation and group-to-role mapping, all covered by tests. None of it
 * had a frontend. An administrator could not configure a single provider without
 * hand-writing HTTP requests, so a whole enterprise capability was, in practice,
 * unreachable.
 *
 * WHAT THE COPY HAS TO BE HONEST ABOUT
 * Three facts are easy to imply falsely on a screen like this, so each has its own
 * string rather than a shared "not configured":
 *
 *   1. A saved configuration is not an enabled one. `is_enabled` is a separate
 *      switch, and a provider with endpoints filled in but enforcement off will
 *      not redirect anybody. The status pill reflects the real flag.
 *   2. A secret is write-only. There is no field that returns the client secret,
 *      so the UI says "set" or "not set" and never implies it can be read back.
 *   3. A SCIM group mapping is not a role grant until an administrator maps it.
 *      The copy says so on the mapping form, because "the IdP already knows our
 *      groups" is exactly the assumption that produces an accidental admin.
 *
 * VOCABULARY
 * "Single sign-on" in prose, "OIDC"/"SAML 2.0" as protocol names (data, never
 * translated). "Provisioning" for SCIM, "directory group" for the IdP side and
 * "workspace role" for ours, so the two are never confused in a sentence.
 */

import { defineMessages } from "./define";

export const identity = defineMessages({
  en: {
    /* ---------------------------------------------------------- page frame */
    "idp.title": "Single sign-on and provisioning",
    "idp.subtitle":
      "Connect your identity provider so your team signs in with the account they already have, and let it manage membership automatically.",
    "idp.adminOnly": "Only a workspace administrator can change these settings.",
    "idp.loadFailed": "Could not load identity settings",
    "idp.retry": "Try again",

    /* ------------------------------------------------------------- overview */
    "idp.overviewTitle": "Current state",
    "idp.overviewSso": "Sign-in providers",
    "idp.overviewSsoOn": "{on} of {total} enabled",
    "idp.overviewTokens": "Provisioning tokens",
    "idp.overviewTokensOn": "{on} active",
    "idp.overviewGroups": "Directory group mappings",
    "idp.overviewGroupsOn": "{on} active",
    "idp.overviewMfa": "Workspace two-factor policy",
    "idp.overviewMfaOn": "Enforced for every member",
    "idp.overviewMfaOff": "Optional",
    "idp.nothingConfigured": "No provider is connected yet",
    "idp.nothingConfiguredBody":
      "Pick a provider below. You will get the exact redirect URL and metadata to paste into its admin console.",

    /* ------------------------------------------------------------ providers */
    "idp.providersTitle": "Providers",
    "idp.protocol": "Protocol",
    "idp.presetHint": "Start from a template and we will fill in the endpoints it publishes.",
    "idp.statusEnabled": "Enabled",
    "idp.statusDisabled": "Saved, not enforcing",
    "idp.statusUnset": "Not configured",
    "idp.configure": "Configure",
    "idp.configured": "Configured",
    "idp.notConfigured": "Not configured",

    /* -------------------------------------------------------- guided setup */
    "idp.setupTitle": "Guided setup",
    "idp.setupBody":
      "These are the exact values to paste into the provider. They are derived from the public origin this deployment is served on.",
    "idp.callbackUrl": "Redirect / callback URL",
    "idp.acsUrl": "SAML assertion consumer service (ACS) URL",
    "idp.entityId": "Service provider entity ID",
    "idp.metadataUrl": "SAML metadata URL",
    "idp.copy": "Copy",
    "idp.copied": "Copied",
    "idp.copyFailed": "Could not copy — select the value and copy it manually",

    /* ---------------------------------------------------------- OIDC fields */
    "idp.oidcTitle": "OpenID Connect",
    "idp.fieldDisplayName": "Display name",
    "idp.fieldDisplayNameHint": "What members see on the sign-in button.",
    "idp.fieldIssuer": "Issuer",
    "idp.fieldIssuerHint": "The `iss` value the provider puts in its tokens. Validated on every sign-in.",
    "idp.fieldDiscovery": "Discovery document URL",
    "idp.fieldDiscoveryHint": "We read the endpoints and signing keys from this document.",
    "idp.fieldClientId": "Client ID",
    "idp.fieldClientSecret": "Client secret",
    "idp.fieldClientSecretSet": "A secret is stored. Leave blank to keep it.",
    "idp.fieldClientSecretUnset": "No secret stored yet.",
    "idp.fieldScopes": "Scopes",
    "idp.fieldScopesHint": "Space separated. `openid` is required; `email` and `profile` are usually enough.",
    "idp.fieldEmailClaim": "Email claim",
    "idp.fieldNameClaim": "Name claim",

    /* ---------------------------------------------------------- SAML fields */
    "idp.samlTitle": "SAML 2.0",
    "idp.fieldSamlEntityId": "Identity provider entity ID",
    "idp.fieldSamlSsoUrl": "Single sign-on URL",
    "idp.fieldSamlSloUrl": "Single logout URL",
    "idp.fieldSamlCert": "Signing certificate (PEM)",
    "idp.fieldSamlCertHint":
      "The public certificate the provider signs assertions with. Assertions that do not verify against it are rejected.",
    "idp.fieldSamlAudience": "Audience restriction",
    "idp.fieldSamlNameId": "NameID format",

    /* ------------------------------------------------- provisioning policy */
    "idp.policyTitle": "Provisioning policy",
    "idp.policyBody":
      "What happens when someone authenticates through this provider for the first time.",
    "idp.fieldAutoProvision": "Create members automatically on first sign-in",
    "idp.fieldAutoProvisionHint":
      "Off means a person must already exist in this workspace. On means their first successful sign-in creates them.",
    "idp.fieldDefaultRole": "Role for automatically created members",
    "idp.fieldDefaultRoleHint":
      "Deliberately does not offer administrator. A provisioning rule that can grant admin is how an identity provider becomes a privilege-escalation path.",
    "idp.fieldAllowedDomains": "Allowed email domains",
    "idp.fieldAllowedDomainsHint":
      "Comma separated. Empty allows any domain the provider will vouch for.",

    /* ---------------------------------------------------------------- save */
    "idp.save": "Save configuration",
    "idp.saving": "Saving…",
    "idp.saved": "Configuration saved",
    "idp.saveFailed": "Could not save the configuration",
    "idp.enable": "Enable this provider",
    "idp.disable": "Disable",
    "idp.enabled": "Provider enabled",
    "idp.disabled": "Provider disabled",
    "idp.validate": "Test configuration",
    "idp.validating": "Testing…",
    "idp.validateOk": "Configuration is complete and reachable",
    "idp.validateFailed": "Configuration has a problem",
    "idp.remove": "Remove configuration",
    "idp.removeConfirm": "Remove this sign-in configuration? Members will no longer be able to use it.",
    "idp.removed": "Configuration removed",

    /* ----------------------------------------------------------------- SCIM */
    "idp.scimTitle": "Automatic provisioning (SCIM 2.0)",
    "idp.scimBody":
      "Give your identity provider a bearer token and it can create, update and deactivate members here without anyone clicking anything.",
    "idp.scimEmpty": "No provisioning token has been issued.",
    "idp.scimIssue": "Issue a token",
    "idp.scimLabel": "Label",
    "idp.scimLabelHint": "Something you will recognise later, for example the provider name.",
    "idp.scimExpiry": "Expires in (days)",
    "idp.scimExpiryHint": "Leave empty for no expiry. A token with an expiry is safer.",
    "idp.scimTokenOnce":
      "Copy this token now. Only its hash is stored, so it cannot be shown again.",
    "idp.scimTokenCreated": "Token issued",
    "idp.scimRotate": "Rotate",
    "idp.scimRotateConfirm":
      "Rotating issues a new token and revokes this one immediately. The provider must be updated before its next sync.",
    "idp.scimRevoke": "Revoke",
    "idp.scimRevokeConfirm": "Revoke this token? Provisioning from the provider will stop immediately.",
    "idp.scimRevoked": "Token revoked",
    "idp.scimRotated": "Token rotated",
    "idp.scimCreated": "Created",
    "idp.scimLastUsed": "Last used",
    "idp.scimNever": "Never",
    "idp.scimExpires": "Expires",
    "idp.scimNoExpiry": "No expiry",
    "idp.scimActive": "Active",
    "idp.scimInactive": "Revoked",

    /* --------------------------------------------------------- group mapping */
    "idp.groupsTitle": "Directory group to workspace role",
    "idp.groupsBody":
      "A group from your identity provider only grants a role once it is mapped here. Nothing is granted implicitly.",
    "idp.groupsEmpty": "No directory group is mapped.",
    "idp.groupKey": "Directory group",
    "idp.groupKeyHint": "The group name or identifier exactly as the provider sends it.",
    "idp.groupDisplay": "Label",
    "idp.groupRole": "Workspace role",
    "idp.groupAdd": "Add mapping",
    "idp.groupAddFailed": "Could not add the mapping",
    "idp.groupAdded": "Mapping added",
    "idp.groupRemoveConfirm": "Remove this group mapping?",
    "idp.groupRemoved": "Mapping removed",
    "idp.groupNoAdmin":
      "Administrator is not offered here. Granting admin from a directory group would let anyone who can edit that group in the provider take over this workspace.",

    /* -------------------------------------------------------------- history */
    "idp.eventsTitle": "Recent provisioning events",
    "idp.eventsEmpty": "No provisioning activity recorded yet.",
    "idp.eventsFailed": "Could not load provisioning events",
    "idp.eventType": "Event",
    "idp.eventActor": "Actor",
    "idp.eventWhen": "When",

    /* ------------------------------------------------------------ nav / misc */
    "idp.tabSso": "Sign-in",
    "idp.tabScim": "Provisioning",
    "idp.tabGroups": "Group mapping",
    "idp.tabEvents": "Activity",
    "idp.permissionDenied": "You do not have permission to view identity settings.",
    "idp.permissionDeniedBody":
      "Ask a workspace administrator for access, or sign in with an administrator account.",
  },

  fr: {
    /* ---------------------------------------------------------- page frame */
    "idp.title": "Authentification unique et provisionnement",
    "idp.subtitle":
      "Raccordez votre fournisseur d’identité pour que votre équipe se connecte avec le compte qu’elle possède déjà, et pour qu’il gère les adhésions automatiquement.",
    "idp.adminOnly": "Seul un administrateur de l’espace de travail peut modifier ces réglages.",
    "idp.loadFailed": "Impossible de charger les réglages d’identité",
    "idp.retry": "Réessayer",

    /* ------------------------------------------------------------- overview */
    "idp.overviewTitle": "État actuel",
    "idp.overviewSso": "Fournisseurs de connexion",
    "idp.overviewSsoOn": "{on} sur {total} activés",
    "idp.overviewTokens": "Jetons de provisionnement",
    "idp.overviewTokensOn": "{on} actifs",
    "idp.overviewGroups": "Correspondances de groupes",
    "idp.overviewGroupsOn": "{on} actives",
    "idp.overviewMfa": "Politique de double facteur de l’espace",
    "idp.overviewMfaOn": "Imposée à chaque membre",
    "idp.overviewMfaOff": "Facultative",
    "idp.nothingConfigured": "Aucun fournisseur n’est encore raccordé",
    "idp.nothingConfiguredBody":
      "Choisissez un fournisseur ci-dessous. Vous obtiendrez l’URL de redirection et les métadonnées exactes à coller dans sa console d’administration.",

    /* ------------------------------------------------------------ providers */
    "idp.providersTitle": "Fournisseurs",
    "idp.protocol": "Protocole",
    "idp.presetHint": "Partez d’un modèle : nous renseignons les points d’accès qu’il publie.",
    "idp.statusEnabled": "Activé",
    "idp.statusDisabled": "Enregistré, non appliqué",
    "idp.statusUnset": "Non configuré",
    "idp.configure": "Configurer",
    "idp.configured": "Configuré",
    "idp.notConfigured": "Non configuré",

    /* -------------------------------------------------------- guided setup */
    "idp.setupTitle": "Configuration guidée",
    "idp.setupBody":
      "Voici les valeurs exactes à coller dans le fournisseur. Elles découlent de l’origine publique sur laquelle ce déploiement est servi.",
    "idp.callbackUrl": "URL de redirection / rappel",
    "idp.acsUrl": "URL du service consommateur d’assertion (ACS)",
    "idp.entityId": "Identifiant d’entité du fournisseur de service",
    "idp.metadataUrl": "URL des métadonnées SAML",
    "idp.copy": "Copier",
    "idp.copied": "Copié",
    "idp.copyFailed": "Copie impossible — sélectionnez la valeur et copiez-la à la main",

    /* ---------------------------------------------------------- OIDC fields */
    "idp.oidcTitle": "OpenID Connect",
    "idp.fieldDisplayName": "Nom affiché",
    "idp.fieldDisplayNameHint": "Ce que les membres voient sur le bouton de connexion.",
    "idp.fieldIssuer": "Émetteur",
    "idp.fieldIssuerHint": "La valeur `iss` que le fournisseur met dans ses jetons. Vérifiée à chaque connexion.",
    "idp.fieldDiscovery": "URL du document de découverte",
    "idp.fieldDiscoveryHint": "Nous y lisons les points d’accès et les clés de signature.",
    "idp.fieldClientId": "Identifiant client",
    "idp.fieldClientSecret": "Secret client",
    "idp.fieldClientSecretSet": "Un secret est enregistré. Laissez vide pour le conserver.",
    "idp.fieldClientSecretUnset": "Aucun secret enregistré pour l’instant.",
    "idp.fieldScopes": "Portées",
    "idp.fieldScopesHint": "Séparées par des espaces. `openid` est requis ; `email` et `profile` suffisent en général.",
    "idp.fieldEmailClaim": "Revendication e-mail",
    "idp.fieldNameClaim": "Revendication du nom",

    /* ---------------------------------------------------------- SAML fields */
    "idp.samlTitle": "SAML 2.0",
    "idp.fieldSamlEntityId": "Identifiant d’entité du fournisseur d’identité",
    "idp.fieldSamlSsoUrl": "URL d’authentification unique",
    "idp.fieldSamlSloUrl": "URL de déconnexion unique",
    "idp.fieldSamlCert": "Certificat de signature (PEM)",
    "idp.fieldSamlCertHint":
      "Le certificat public avec lequel le fournisseur signe ses assertions. Une assertion qui ne s’y vérifie pas est rejetée.",
    "idp.fieldSamlAudience": "Restriction d’audience",
    "idp.fieldSamlNameId": "Format du NameID",

    /* ------------------------------------------------- provisioning policy */
    "idp.policyTitle": "Politique de provisionnement",
    "idp.policyBody":
      "Ce qui se passe lorsqu’une personne s’authentifie pour la première fois par ce fournisseur.",
    "idp.fieldAutoProvision": "Créer les membres automatiquement à la première connexion",
    "idp.fieldAutoProvisionHint":
      "Désactivé : la personne doit déjà exister dans cet espace. Activé : sa première connexion réussie la crée.",
    "idp.fieldDefaultRole": "Rôle des membres créés automatiquement",
    "idp.fieldDefaultRoleHint":
      "L’option administrateur est volontairement absente. Une règle de provisionnement qui peut accorder admin est ce qui transforme un fournisseur d’identité en voie d’élévation de privilèges.",
    "idp.fieldAllowedDomains": "Domaines e-mail autorisés",
    "idp.fieldAllowedDomainsHint":
      "Séparés par des virgules. Vide autorise tout domaine que le fournisseur atteste.",

    /* ---------------------------------------------------------------- save */
    "idp.save": "Enregistrer la configuration",
    "idp.saving": "Enregistrement…",
    "idp.saved": "Configuration enregistrée",
    "idp.saveFailed": "Impossible d’enregistrer la configuration",
    "idp.enable": "Activer ce fournisseur",
    "idp.disable": "Désactiver",
    "idp.enabled": "Fournisseur activé",
    "idp.disabled": "Fournisseur désactivé",
    "idp.validate": "Tester la configuration",
    "idp.validating": "Test en cours…",
    "idp.validateOk": "La configuration est complète et joignable",
    "idp.validateFailed": "La configuration pose un problème",
    "idp.remove": "Supprimer la configuration",
    "idp.removeConfirm": "Supprimer cette configuration de connexion ? Les membres ne pourront plus l’utiliser.",
    "idp.removed": "Configuration supprimée",

    /* ----------------------------------------------------------------- SCIM */
    "idp.scimTitle": "Provisionnement automatique (SCIM 2.0)",
    "idp.scimBody":
      "Donnez un jeton porteur à votre fournisseur d’identité : il pourra créer, mettre à jour et désactiver des membres ici sans que personne ne clique.",
    "idp.scimEmpty": "Aucun jeton de provisionnement n’a été émis.",
    "idp.scimIssue": "Émettre un jeton",
    "idp.scimLabel": "Libellé",
    "idp.scimLabelHint": "Quelque chose que vous reconnaîtrez plus tard, par exemple le nom du fournisseur.",
    "idp.scimExpiry": "Expire dans (jours)",
    "idp.scimExpiryHint": "Laissez vide pour aucune expiration. Un jeton avec expiration est plus sûr.",
    "idp.scimTokenOnce":
      "Copiez ce jeton maintenant. Seule son empreinte est conservée, il ne pourra plus être affiché.",
    "idp.scimTokenCreated": "Jeton émis",
    "idp.scimRotate": "Renouveler",
    "idp.scimRotateConfirm":
      "Le renouvellement émet un nouveau jeton et révoque celui-ci immédiatement. Le fournisseur doit être mis à jour avant sa prochaine synchronisation.",
    "idp.scimRevoke": "Révoquer",
    "idp.scimRevokeConfirm": "Révoquer ce jeton ? Le provisionnement depuis le fournisseur s’arrêtera immédiatement.",
    "idp.scimRevoked": "Jeton révoqué",
    "idp.scimRotated": "Jeton renouvelé",
    "idp.scimCreated": "Créé le",
    "idp.scimLastUsed": "Dernier usage",
    "idp.scimNever": "Jamais",
    "idp.scimExpires": "Expire le",
    "idp.scimNoExpiry": "Sans expiration",
    "idp.scimActive": "Actif",
    "idp.scimInactive": "Révoqué",

    /* --------------------------------------------------------- group mapping */
    "idp.groupsTitle": "Groupe d’annuaire vers rôle de l’espace",
    "idp.groupsBody":
      "Un groupe de votre fournisseur d’identité n’accorde un rôle qu’une fois correspondance faite ici. Rien n’est accordé implicitement.",
    "idp.groupsEmpty": "Aucun groupe d’annuaire n’est associé.",
    "idp.groupKey": "Groupe d’annuaire",
    "idp.groupKeyHint": "Le nom ou l’identifiant du groupe exactement tel que le fournisseur l’envoie.",
    "idp.groupDisplay": "Libellé",
    "idp.groupRole": "Rôle dans l’espace",
    "idp.groupAdd": "Ajouter la correspondance",
    "idp.groupAddFailed": "Impossible d’ajouter la correspondance",
    "idp.groupAdded": "Correspondance ajoutée",
    "idp.groupRemoveConfirm": "Supprimer cette correspondance de groupe ?",
    "idp.groupRemoved": "Correspondance supprimée",
    "idp.groupNoAdmin":
      "L’option administrateur est absente ici. Accorder admin depuis un groupe d’annuaire permettrait à quiconque peut modifier ce groupe chez le fournisseur de prendre le contrôle de cet espace.",

    /* -------------------------------------------------------------- history */
    "idp.eventsTitle": "Événements de provisionnement récents",
    "idp.eventsEmpty": "Aucune activité de provisionnement enregistrée.",
    "idp.eventsFailed": "Impossible de charger les événements de provisionnement",
    "idp.eventType": "Événement",
    "idp.eventActor": "Auteur",
    "idp.eventWhen": "Quand",

    /* ------------------------------------------------------------ nav / misc */
    "idp.tabSso": "Connexion",
    "idp.tabScim": "Provisionnement",
    "idp.tabGroups": "Correspondance de groupes",
    "idp.tabEvents": "Activité",
    "idp.permissionDenied": "Vous n’avez pas l’autorisation de consulter les réglages d’identité.",
    "idp.permissionDeniedBody":
      "Demandez l’accès à un administrateur de l’espace, ou connectez-vous avec un compte administrateur.",
  },
});
