/**
 * The Security & Access Control Center (`/security-center`).
 *
 * WHY ITS OWN MODULE
 * `security.ts` already carries seven surfaces and 1,500 lines. This page is a
 * fourth register-sized surface with four tabs of its own, so it gets a named
 * module rather than another 180 keys appended to a file nobody can read end to
 * end. It is registered in the `PARTS` array in `lib/i18n.ts` with the rest.
 *
 * WHAT IS REUSED, NOT REDEFINED
 * The role words (`shell.role.admin` …), the shared verbs (`common.*`), and the
 * status words (`status.*`) already exist in `core.ts`. They are referenced from
 * the page, never copied here: a second spelling of "Admin" is how a product
 * starts to drift.
 *
 * VOCABULARY
 * "Two-factor" for the second factor (the API field is `totp_enabled`, the UI
 * says what a customer says), "audit trail" not "audit log" in prose, "member"
 * not "user" (a workspace has members; a person has an account). No string here
 * describes an offensive-security vendor.
 *
 * HONESTY RULES ENCODED HERE
 * The one-time tokens say so in their own strings ("shown once … cannot be
 * retrieved again") rather than relying on a footnote somewhere else. The chain
 * verification has a string for a failure WITH a reason and a distinct one for a
 * failure WITHOUT one, because "unverified, no reason given" is a different fact
 * from "verified, and here is why not".
 */

import { defineMessages } from "./define";

export const securityCenter = defineMessages({
  en: {
    /* ═════════════════════════════════════ page chrome ═══════════════════ */
    "sc.eyebrow": "Identity · Access · Audit",
    "sc.title": "Security & Access Control",
    "sc.lead":
      "Who can act in this workspace, how they prove it is them, which machine credentials exist, and the tamper-evident record of everything that changed.",
    "sc.readOnlyNotice":
      "You can review every setting on this page. Changing members, policy, keys or sessions requires a workspace Admin.",
    "sc.forbidden": "Your role does not allow this action.",
    "sc.sectionUnavailable": "This section could not be loaded",

    /* ═════════════════════════════════════ KPI strip ═════════════════════ */
    "sc.kpi.members": "Members",
    "sc.kpi.membersHint": "{active} active · {suspended} suspended",
    "sc.kpi.mfa": "Two-factor coverage",
    "sc.kpi.mfaHint": "{enrolled} of {total} enrolled",
    "sc.kpi.mfaPolicyOn": "Required for everyone",
    "sc.kpi.mfaPolicyOff": "Optional per member",
    "sc.kpi.sessions": "Live sessions",
    "sc.kpi.sessionsHint": "{count} not revoked",
    "sc.kpi.keys": "API keys",
    "sc.kpi.keysHint": "{count} revoked",
    "sc.kpi.pending": "Awaiting data",

    /* ═════════════════════════════════════ tabs ══════════════════════════ */
    "sc.tabsAria": "Security center sections",
    "sc.tab.team": "Team & Access",
    "sc.tab.mfa": "Two-Factor & Sessions",
    "sc.tab.keys": "API Keys",
    "sc.tab.audit": "Audit Trail",

    /* ═════════════════════════════════════ team tab ══════════════════════ */
    "sc.team.lead":
      "Every person with access to this workspace, the role that bounds what they may change, and the control, policy and task scopes they own.",
    "sc.team.invite": "Invite member",
    "sc.team.colMember": "Member",
    "sc.team.colRole": "Role",
    "sc.team.colMfa": "Two-factor",
    "sc.team.colStatus": "State",
    "sc.team.colAssignments": "Scopes",
    "sc.team.colLastLogin": "Last sign-in",
    "sc.team.you": "You",
    "sc.team.mfaOn": "Enrolled",
    "sc.team.mfaOff": "Not enrolled",
    "sc.team.stateActive": "Active",
    "sc.team.stateSuspended": "Suspended",
    "sc.team.scopesCount": "{count} assigned",
    "sc.team.scopesNone": "None assigned",
    "sc.team.neverSignedIn": "Never signed in",
    "sc.team.memberSince": "Member since {date}",
    "sc.team.roleAria": "Workspace role for {email}",
    "sc.team.suspend": "Suspend",
    "sc.team.reactivate": "Reactivate",
    "sc.team.editScopes": "Edit scopes",
    "sc.team.editScopesAria": "Edit access scopes for {email}",
    "sc.team.resend": "Reissue invite",
    "sc.team.resendAria": "Reissue the invitation for {email}",
    "sc.team.suspended": "{email} is suspended and can no longer sign in.",
    "sc.team.reactivated": "{email} can sign in again.",
    "sc.team.roleChanged": "Role updated for {email}.",
    "sc.team.roleError": "The role could not be changed.",
    "sc.team.suspendError": "The member could not be suspended.",
    "sc.team.reactivateError": "The member could not be reactivated.",
    "sc.team.emptyTitle": "No one else has been invited yet",
    "sc.team.emptyBody":
      "This workspace has a single account. Invite the compliance manager who will own the control assessments, and the auditor who will review the evidence.",
    "sc.team.emptyAction": "Invite the first member",

    /* ═════════════════════════════════════ invite dialog ══════════════════ */
    "sc.invite.title": "Invite a member",
    "sc.invite.resendTitle": "Reissue an invitation",
    "sc.invite.lead":
      "The invitation creates the account immediately and returns a single-use token. Give the token to the person over a channel you trust.",
    "sc.invite.resendLead":
      "This issues a fresh single-use token for an existing invitation. Any token handed out earlier stops being the one to quote.",
    "sc.invite.email": "Email address",
    "sc.invite.emailPlaceholder": "name@company.com",
    "sc.invite.role": "Workspace role",
    "sc.invite.roleHint":
      "An Admin manages members, policy and keys. A Manager owns assessments. An Auditor reviews configuration read-only.",
    "sc.invite.submit": "Send invitation",
    "sc.invite.sending": "Sending…",
    "sc.invite.submitResend": "Issue a new token",
    "sc.invite.invalidEmail": "Enter a valid email address.",
    "sc.invite.failed": "The invitation could not be created.",
    "sc.invite.tokenTitle": "Invitation token",
    "sc.invite.tokenWarning":
      "Copy this token now. It is shown once and cannot be retrieved again — reissue the invitation if it is lost.",
    "sc.invite.tokenAria": "Invitation token for {email}",
    "sc.invite.created": "Invitation created for {email}.",
    "sc.invite.reissued": "A new invitation token was issued for {email}.",
    "sc.invite.done": "Done",

    /* ═════════════════════════════════════ scope editor ═══════════════════ */
    "sc.scopes.eyebrow": "Access scope",
    "sc.scopes.title": "Scopes for {email}",
    "sc.scopes.lead":
      "One identifier per line. These are the controls, policies and tasks this member is accountable for; an empty list means no assignment.",
    "sc.scopes.controls": "Owned controls",
    "sc.scopes.controlsHint": "Control identifiers, for example A.5.1",
    "sc.scopes.policies": "Owned policies",
    "sc.scopes.policiesHint": "Policy identifiers from the policy register",
    "sc.scopes.tasks": "Owned tasks",
    "sc.scopes.tasksHint": "Evidence task identifiers the member may act on",
    "sc.scopes.summary": "{controls} controls · {policies} policies · {tasks} tasks",
    "sc.scopes.save": "Save scopes",
    "sc.scopes.saving": "Saving…",
    "sc.scopes.saved": "Access scopes updated for {email}.",
    "sc.scopes.failed": "The access scopes could not be saved.",

    /* ═════════════════════════════════════ two-factor tab ═════════════════ */
    "sc.mfa.lead":
      "Your own second factor, the workspace rule that makes it mandatory, and every session currently holding a valid token.",
    "sc.mfa.mineTitle": "Your second factor",
    "sc.mfa.mineBody":
      "A time-based one-time code from an authenticator app. Enrollment is confirmed with a code before it takes effect.",
    "sc.mfa.stateOn": "Enabled",
    "sc.mfa.stateOff": "Not enabled",
    "sc.mfa.enable": "Enable two-factor",
    "sc.mfa.preparing": "Preparing…",
    "sc.mfa.enrollTitle": "Enable two-factor authentication",
    "sc.mfa.enrollLead":
      "Add the secret to your authenticator app — or open the setup link on the device — then confirm with the six-digit code it shows.",
    "sc.mfa.secret": "Secret",
    "sc.mfa.secretAria": "Two-factor secret",
    "sc.mfa.secretHint":
      "Type this into the authenticator app if it cannot scan the setup link. It is only a shared secret until the code below confirms it.",
    "sc.mfa.uri": "Setup link",
    "sc.mfa.uriAria": "Authenticator setup link",
    "sc.mfa.code": "Six-digit code",
    "sc.mfa.codeHint": "The code changes every thirty seconds.",
    "sc.mfa.verify": "Verify and enable",
    "sc.mfa.verifying": "Verifying…",
    "sc.mfa.codeInvalid": "Enter the six digits from your authenticator app.",
    "sc.mfa.enrollFailed": "The enrollment could not be started.",
    "sc.mfa.verifyFailed": "The code was rejected. Check that your device clock is correct and try again.",
    "sc.mfa.enabled": "Two-factor authentication is now enabled.",
    "sc.mfa.recoveryTitle": "Recovery codes",
    "sc.mfa.recoveryWarning":
      "Store these codes now. They are shown once, each one works a single time, and they cannot be retrieved again.",
    "sc.mfa.recoveryAria": "Recovery codes",
    "sc.mfa.recoveryDone": "I have stored them",
    "sc.mfa.disable": "Disable two-factor",
    "sc.mfa.disableTitle": "Disable two-factor authentication",
    "sc.mfa.disableLead":
      "Disabling weakens this account. Confirm with your password and a current authenticator code.",
    "sc.mfa.password": "Password",
    "sc.mfa.passwordRequired": "Enter your password.",
    "sc.mfa.disabling": "Disabling…",
    "sc.mfa.disabled": "Two-factor authentication is now disabled.",
    "sc.mfa.disableFailed": "The second factor could not be disabled.",
    "sc.mfa.policyTitle": "Workspace policy",
    "sc.mfa.policyBody":
      "When enforcement is on, a member who has not enrolled is asked to enroll at sign-in. Turning it on does not enroll anyone retroactively.",
    "sc.mfa.policyToggle": "Require two-factor for every member",
    "sc.mfa.policyOn": "Required",
    "sc.mfa.policyOff": "Not required",
    "sc.mfa.policyMissing": "{count} members have not enrolled yet",
    "sc.mfa.policyMissingNone": "Every member has enrolled",
    "sc.mfa.policyUnknown":
      "The member list is not visible to your role, so the workspace total cannot be stated here.",
    "sc.mfa.policyReadOnly": "Only a workspace Admin can change this.",
    "sc.mfa.policyConfirmOnTitle": "Require two-factor for everyone?",
    "sc.mfa.policyConfirmOnBody":
      "{count} members have not enrolled yet. They will be asked to enroll the next time they sign in.",
    "sc.mfa.policyConfirmOffTitle": "Stop requiring two-factor?",
    "sc.mfa.policyConfirmOffBody":
      "Members keep the second factor they already enrolled, but new members will not be asked for one.",
    "sc.mfa.policySaved": "Workspace two-factor policy updated.",
    "sc.mfa.policyFailed": "The workspace policy could not be updated.",

    /* ═════════════════════════════════════ sessions ═══════════════════════ */
    "sc.sessions.title": "Active sessions",
    "sc.sessions.lead":
      "Every session holding a token for your account. Revocation takes effect on the next request, not at the next sign-in.",
    "sc.sessions.colDevice": "Device",
    "sc.sessions.colIp": "IP address",
    "sc.sessions.colCreated": "Signed in",
    "sc.sessions.colLastSeen": "Last seen",
    "sc.sessions.colState": "State",
    "sc.sessions.current": "This session",
    "sc.sessions.stateActive": "Active",
    "sc.sessions.stateRevoked": "Revoked",
    "sc.sessions.unknownDevice": "Unrecognised client",
    "sc.sessions.revoke": "Revoke",
    "sc.sessions.revoking": "Revoking…",
    "sc.sessions.revokeAria": "Revoke the session on {device}",
    "sc.sessions.revokeOthers": "Revoke all other sessions",
    "sc.sessions.revokeOthersAria": "Revoke every session except this one",
    "sc.sessions.revoked": "Session revoked.",
    "sc.sessions.revokedOthers": "{count} other sessions revoked.",
    "sc.sessions.revokeFailed": "The session could not be revoked.",
    "sc.sessions.revokeOthersFailed": "The other sessions could not be revoked.",
    "sc.sessions.emptyTitle": "No session recorded",
    "sc.sessions.emptyBody":
      "A session is written the moment an account signs in. If this list is empty, the account has not signed in since session tracking was enabled.",

    /* ═════════════════════════════════════ API keys ═══════════════════════ */
    "sc.keys.lead":
      "Machine credentials for CI/CD ingestion. Only a hash and a prefix are stored, so a key can be revoked but never read back.",
    "sc.keys.create": "Create key",
    "sc.keys.colName": "Name",
    "sc.keys.colPrefix": "Prefix",
    "sc.keys.colScopes": "Scopes",
    "sc.keys.colLastUsed": "Last used",
    "sc.keys.colCreated": "Created",
    "sc.keys.colState": "State",
    "sc.keys.stateActive": "Active",
    "sc.keys.stateRevoked": "Revoked",
    "sc.keys.neverUsed": "Never used",
    "sc.keys.revoke": "Revoke",
    "sc.keys.revoking": "Revoking…",
    "sc.keys.revokeAria": "Revoke the key named {name}",
    "sc.keys.revokeTitle": "Revoke this key?",
    "sc.keys.revokeBody":
      "Any pipeline still presenting {prefix} starts failing immediately. A revoked key cannot be restored — create a new one instead.",
    "sc.keys.revoked": "Key revoked.",
    "sc.keys.revokeFailed": "The key could not be revoked.",
    "sc.keys.emptyTitle": "No API key yet",
    "sc.keys.emptyBody":
      "Create a scoped key so your pipeline can push evidence and read posture without a human signing in.",
    "sc.keys.emptyAction": "Create the first key",
    "sc.keys.createTitle": "Create an API key",
    "sc.keys.createLead":
      "Grant the narrowest set of scopes the job needs. The raw key is shown once, on the next screen.",
    "sc.keys.name": "Key name",
    "sc.keys.namePlaceholder": "GitHub Actions — nightly posture sync",
    "sc.keys.nameRequired": "Give the key a name you will recognise later.",
    "sc.keys.scopes": "Scopes",
    "sc.keys.scopesRequired": "Select at least one scope.",
    "sc.keys.scope.read": "Read posture",
    "sc.keys.scope.readHint": "Read framework readiness and control states.",
    "sc.keys.scope.write": "Write evidence",
    "sc.keys.scope.writeHint": "Attach evidence records to controls.",
    "sc.keys.scope.ci": "CI ingestion",
    "sc.keys.scope.ciHint": "Push check results from a build pipeline.",
    "sc.keys.submit": "Create key",
    "sc.keys.creating": "Creating…",
    "sc.keys.createFailed": "The key could not be created.",
    "sc.keys.tokenTitle": "Your new API key",
    "sc.keys.tokenWarning":
      "Copy this key now. It is shown once; afterwards only its prefix remains visible.",
    "sc.keys.tokenAria": "Raw API key",
    "sc.keys.tokenLead":
      "The key was created and is already active. Send it to the pipeline with whatever secret store that pipeline uses.",
    "sc.keys.created": "Key {name} created.",
    "sc.keys.done": "Done",

    /* ═════════════════════════════════════ audit trail ════════════════════ */
    "sc.audit.lead":
      "Every recorded change, in order, each entry carrying the SHA-256 hash of its own payload and the hash before it. Editing one record breaks every hash after it.",
    "sc.audit.filtersAria": "Audit trail filters",
    "sc.audit.filterActor": "Actor",
    "sc.audit.filterActorPlaceholder": "name@company.com",
    "sc.audit.filterAction": "Action",
    "sc.audit.filterActionPlaceholder": "member.invite",
    "sc.audit.filterObject": "Resource type",
    "sc.audit.filterObjectPlaceholder": "member",
    "sc.audit.filterFrom": "From",
    "sc.audit.filterTo": "To",
    "sc.audit.apply": "Apply filters",
    "sc.audit.reset": "Clear filters",
    "sc.audit.colSeq": "Seq",
    "sc.audit.colWhen": "When",
    "sc.audit.colActor": "Actor",
    "sc.audit.colAction": "Action",
    "sc.audit.colObject": "Resource",
    "sc.audit.colHash": "Hash",
    "sc.audit.inspect": "Inspect",
    "sc.audit.inspectAria": "Inspect the payload of record {seq}",
    "sc.audit.verify": "Verify hash chain",
    "sc.audit.verifying": "Verifying…",
    "sc.audit.verifyOk": "{count} records verified. Every hash matches the record before it.",
    "sc.audit.verifyOkEmpty": "The trail is empty, so there is nothing to verify yet.",
    "sc.audit.verifyFailed": "Chain verification failed: {reason}",
    "sc.audit.verifyBrokenAt": "First record that does not chain: sequence {seq}",
    "sc.audit.verifyFailedNoReason":
      "Chain verification failed without reporting a reason. Treat the trail as unverified until it is re-checked.",
    "sc.audit.verifyError": "The verification could not be run.",
    "sc.audit.exportCsv": "Export CSV",
    "sc.audit.exportJson": "Export JSON",
    "sc.audit.exporting": "Exporting…",
    "sc.audit.exported": "Export downloaded with the current filters.",
    "sc.audit.exportFailed": "The export could not be downloaded.",
    "sc.audit.range": "{from}–{to} of {total}",
    "sc.audit.prev": "Previous page",
    "sc.audit.next": "Next page",
    "sc.audit.emptyTitle": "The trail is empty",
    "sc.audit.emptyBody":
      "Entries appear as soon as anyone changes something in this workspace. Invite a member or create a key and the first record is written.",
    "sc.audit.emptyFilteredTitle": "No entry matches these filters",
    "sc.audit.emptyFilteredBody":
      "The trail has records, but none for this actor, action, resource or date range. Clear the filters to see everything.",
    "sc.audit.payloadEyebrow": "Audit record",
    "sc.audit.payloadTitle": "Record {seq}",
    "sc.audit.payloadObject": "{type} · {id}",
    "sc.audit.payloadNone": "No payload was stored for this entry.",
    "sc.audit.payloadLabel": "Payload",
    "sc.audit.hashLabel": "Hash",
    "sc.audit.previousHashLabel": "Previous hash",
    "sc.audit.genesis": "First record in the chain"
  },

  fr: {
    /* ═════════════════════════════════════ page chrome ═══════════════════ */
    "sc.eyebrow": "Identité · Accès · Audit",
    "sc.title": "Sécurité et contrôle des accès",
    "sc.lead":
      "Qui peut agir dans cet espace, comment chaque personne prouve son identité, quels identifiants machine existent, et la trace infalsifiable de tout ce qui a changé.",
    "sc.readOnlyNotice":
      "Vous pouvez consulter tous les réglages de cette page. Modifier les membres, la politique, les clés ou les sessions exige le rôle Administrateur.",
    "sc.forbidden": "Votre rôle ne permet pas cette action.",
    "sc.sectionUnavailable": "Cette section n'a pas pu être chargée",

    /* ═════════════════════════════════════ KPI strip ═════════════════════ */
    "sc.kpi.members": "Membres",
    "sc.kpi.membersHint": "{active} actifs · {suspended} suspendus",
    "sc.kpi.mfa": "Couverture du second facteur",
    "sc.kpi.mfaHint": "{enrolled} sur {total} activés",
    "sc.kpi.mfaPolicyOn": "Obligatoire pour tous",
    "sc.kpi.mfaPolicyOff": "Facultatif par membre",
    "sc.kpi.sessions": "Sessions en cours",
    "sc.kpi.sessionsHint": "{count} non révoquées",
    "sc.kpi.keys": "Clés d'API",
    "sc.kpi.keysHint": "{count} révoquées",
    "sc.kpi.pending": "Donnée en attente",

    /* ═════════════════════════════════════ tabs ══════════════════════════ */
    "sc.tabsAria": "Sections du centre de sécurité",
    "sc.tab.team": "Équipe et accès",
    "sc.tab.mfa": "Second facteur et sessions",
    "sc.tab.keys": "Clés d'API",
    "sc.tab.audit": "Piste d'audit",

    /* ═════════════════════════════════════ team tab ══════════════════════ */
    "sc.team.lead":
      "Chaque personne ayant accès à cet espace, le rôle qui borne ce qu'elle peut modifier, et les périmètres de contrôles, de politiques et de tâches dont elle répond.",
    "sc.team.invite": "Inviter un membre",
    "sc.team.colMember": "Membre",
    "sc.team.colRole": "Rôle",
    "sc.team.colMfa": "Second facteur",
    "sc.team.colStatus": "État",
    "sc.team.colAssignments": "Périmètres",
    "sc.team.colLastLogin": "Dernière connexion",
    "sc.team.you": "Vous",
    "sc.team.mfaOn": "Activé",
    "sc.team.mfaOff": "Non activé",
    "sc.team.stateActive": "Actif",
    "sc.team.stateSuspended": "Suspendu",
    "sc.team.scopesCount": "{count} affectés",
    "sc.team.scopesNone": "Aucune affectation",
    "sc.team.neverSignedIn": "Jamais connecté",
    "sc.team.memberSince": "Membre depuis le {date}",
    "sc.team.roleAria": "Rôle dans l'espace pour {email}",
    "sc.team.suspend": "Suspendre",
    "sc.team.reactivate": "Réactiver",
    "sc.team.editScopes": "Modifier les périmètres",
    "sc.team.editScopesAria": "Modifier les périmètres d'accès de {email}",
    "sc.team.resend": "Réémettre l'invitation",
    "sc.team.resendAria": "Réémettre l'invitation de {email}",
    "sc.team.suspended": "{email} est suspendu et ne peut plus se connecter.",
    "sc.team.reactivated": "{email} peut de nouveau se connecter.",
    "sc.team.roleChanged": "Rôle mis à jour pour {email}.",
    "sc.team.roleError": "Le rôle n'a pas pu être modifié.",
    "sc.team.suspendError": "Le membre n'a pas pu être suspendu.",
    "sc.team.reactivateError": "Le membre n'a pas pu être réactivé.",
    "sc.team.emptyTitle": "Personne d'autre n'a encore été invité",
    "sc.team.emptyBody":
      "Cet espace ne compte qu'un seul compte. Invitez le responsable conformité qui portera l'évaluation des contrôles, puis l'auditeur qui examinera les preuves.",
    "sc.team.emptyAction": "Inviter le premier membre",

    /* ═════════════════════════════════════ invite dialog ══════════════════ */
    "sc.invite.title": "Inviter un membre",
    "sc.invite.resendTitle": "Réémettre une invitation",
    "sc.invite.lead":
      "L'invitation crée le compte immédiatement et renvoie un jeton à usage unique. Transmettez ce jeton par un canal de confiance.",
    "sc.invite.resendLead":
      "Un nouveau jeton à usage unique est émis pour une invitation existante. Tout jeton remis auparavant cesse d'être celui à présenter.",
    "sc.invite.email": "Adresse e-mail",
    "sc.invite.emailPlaceholder": "nom@entreprise.com",
    "sc.invite.role": "Rôle dans l'espace",
    "sc.invite.roleHint":
      "Un administrateur gère les membres, la politique et les clés. Un responsable porte les évaluations. Un auditeur consulte la configuration en lecture seule.",
    "sc.invite.submit": "Envoyer l'invitation",
    "sc.invite.sending": "Envoi…",
    "sc.invite.submitResend": "Émettre un nouveau jeton",
    "sc.invite.invalidEmail": "Saisissez une adresse e-mail valide.",
    "sc.invite.failed": "L'invitation n'a pas pu être créée.",
    "sc.invite.tokenTitle": "Jeton d'invitation",
    "sc.invite.tokenWarning":
      "Copiez ce jeton maintenant. Il n'est affiché qu'une fois et ne peut plus être récupéré : réémettez l'invitation s'il est perdu.",
    "sc.invite.tokenAria": "Jeton d'invitation pour {email}",
    "sc.invite.created": "Invitation créée pour {email}.",
    "sc.invite.reissued": "Un nouveau jeton d'invitation a été émis pour {email}.",
    "sc.invite.done": "Terminé",

    /* ═════════════════════════════════════ scope editor ═══════════════════ */
    "sc.scopes.eyebrow": "Périmètre d'accès",
    "sc.scopes.title": "Périmètres de {email}",
    "sc.scopes.lead":
      "Un identifiant par ligne. Ce sont les contrôles, politiques et tâches dont ce membre répond ; une liste vide signifie aucune affectation.",
    "sc.scopes.controls": "Contrôles détenus",
    "sc.scopes.controlsHint": "Identifiants de contrôle, par exemple A.5.1",
    "sc.scopes.policies": "Politiques détenues",
    "sc.scopes.policiesHint": "Identifiants issus du registre des politiques",
    "sc.scopes.tasks": "Tâches détenues",
    "sc.scopes.tasksHint": "Identifiants de tâches de preuve sur lesquelles le membre peut agir",
    "sc.scopes.summary": "{controls} contrôles · {policies} politiques · {tasks} tâches",
    "sc.scopes.save": "Enregistrer les périmètres",
    "sc.scopes.saving": "Enregistrement…",
    "sc.scopes.saved": "Périmètres d'accès mis à jour pour {email}.",
    "sc.scopes.failed": "Les périmètres d'accès n'ont pas pu être enregistrés.",

    /* ═════════════════════════════════════ two-factor tab ═════════════════ */
    "sc.mfa.lead":
      "Votre propre second facteur, la règle de l'espace qui le rend obligatoire, et chaque session détenant actuellement un jeton valide.",
    "sc.mfa.mineTitle": "Votre second facteur",
    "sc.mfa.mineBody":
      "Un code temporaire basé sur le temps, fourni par une application d'authentification. L'activation n'est effective qu'après confirmation par un code.",
    "sc.mfa.stateOn": "Activé",
    "sc.mfa.stateOff": "Non activé",
    "sc.mfa.enable": "Activer le second facteur",
    "sc.mfa.preparing": "Préparation…",
    "sc.mfa.enrollTitle": "Activer l'authentification à deux facteurs",
    "sc.mfa.enrollLead":
      "Ajoutez le secret à votre application d'authentification — ou ouvrez le lien de configuration sur l'appareil — puis confirmez avec le code à six chiffres affiché.",
    "sc.mfa.secret": "Secret",
    "sc.mfa.secretAria": "Secret du second facteur",
    "sc.mfa.secretHint":
      "Saisissez-le dans l'application d'authentification si elle ne peut pas lire le lien de configuration. Ce n'est qu'un secret partagé jusqu'à confirmation par le code ci-dessous.",
    "sc.mfa.uri": "Lien de configuration",
    "sc.mfa.uriAria": "Lien de configuration de l'application d'authentification",
    "sc.mfa.code": "Code à six chiffres",
    "sc.mfa.codeHint": "Le code change toutes les trente secondes.",
    "sc.mfa.verify": "Vérifier et activer",
    "sc.mfa.verifying": "Vérification…",
    "sc.mfa.codeInvalid": "Saisissez les six chiffres affichés par votre application.",
    "sc.mfa.enrollFailed": "L'activation n'a pas pu être préparée.",
    "sc.mfa.verifyFailed":
      "Le code a été refusé. Vérifiez que l'horloge de votre appareil est juste, puis réessayez.",
    "sc.mfa.enabled": "L'authentification à deux facteurs est désormais active.",
    "sc.mfa.recoveryTitle": "Codes de secours",
    "sc.mfa.recoveryWarning":
      "Conservez ces codes maintenant. Ils ne sont affichés qu'une fois, chacun ne sert qu'une seule fois, et ils ne peuvent plus être récupérés.",
    "sc.mfa.recoveryAria": "Codes de secours",
    "sc.mfa.recoveryDone": "Je les ai conservés",
    "sc.mfa.disable": "Désactiver le second facteur",
    "sc.mfa.disableTitle": "Désactiver l'authentification à deux facteurs",
    "sc.mfa.disableLead":
      "La désactivation affaiblit ce compte. Confirmez avec votre mot de passe et un code d'authentification courant.",
    "sc.mfa.password": "Mot de passe",
    "sc.mfa.passwordRequired": "Saisissez votre mot de passe.",
    "sc.mfa.disabling": "Désactivation…",
    "sc.mfa.disabled": "L'authentification à deux facteurs est désormais désactivée.",
    "sc.mfa.disableFailed": "Le second facteur n'a pas pu être désactivé.",
    "sc.mfa.policyTitle": "Politique de l'espace",
    "sc.mfa.policyBody":
      "Lorsque l'obligation est active, un membre non activé est invité à s'activer à la connexion. L'activer n'active personne rétroactivement.",
    "sc.mfa.policyToggle": "Exiger le second facteur pour tous les membres",
    "sc.mfa.policyOn": "Obligatoire",
    "sc.mfa.policyOff": "Non obligatoire",
    "sc.mfa.policyMissing": "{count} membres ne sont pas encore activés",
    "sc.mfa.policyMissingNone": "Tous les membres sont activés",
    "sc.mfa.policyUnknown":
      "La liste des membres n'est pas visible pour votre rôle : le total de l'espace ne peut pas être indiqué ici.",
    "sc.mfa.policyReadOnly": "Seul un administrateur de l'espace peut modifier ceci.",
    "sc.mfa.policyConfirmOnTitle": "Exiger le second facteur pour tous ?",
    "sc.mfa.policyConfirmOnBody":
      "{count} membres ne sont pas encore activés. Ils seront invités à s'activer lors de leur prochaine connexion.",
    "sc.mfa.policyConfirmOffTitle": "Ne plus exiger le second facteur ?",
    "sc.mfa.policyConfirmOffBody":
      "Les membres conservent le second facteur déjà activé, mais les nouveaux membres n'y seront pas invités.",
    "sc.mfa.policySaved": "Politique du second facteur mise à jour.",
    "sc.mfa.policyFailed": "La politique de l'espace n'a pas pu être mise à jour.",

    /* ═════════════════════════════════════ sessions ═══════════════════════ */
    "sc.sessions.title": "Sessions actives",
    "sc.sessions.lead":
      "Chaque session détenant un jeton pour votre compte. La révocation s'applique à la requête suivante, pas à la prochaine connexion.",
    "sc.sessions.colDevice": "Appareil",
    "sc.sessions.colIp": "Adresse IP",
    "sc.sessions.colCreated": "Connexion",
    "sc.sessions.colLastSeen": "Dernière activité",
    "sc.sessions.colState": "État",
    "sc.sessions.current": "Cette session",
    "sc.sessions.stateActive": "Active",
    "sc.sessions.stateRevoked": "Révoquée",
    "sc.sessions.unknownDevice": "Client non identifié",
    "sc.sessions.revoke": "Révoquer",
    "sc.sessions.revoking": "Révocation…",
    "sc.sessions.revokeAria": "Révoquer la session sur {device}",
    "sc.sessions.revokeOthers": "Révoquer toutes les autres sessions",
    "sc.sessions.revokeOthersAria": "Révoquer toutes les sessions sauf celle-ci",
    "sc.sessions.revoked": "Session révoquée.",
    "sc.sessions.revokedOthers": "{count} autres sessions révoquées.",
    "sc.sessions.revokeFailed": "La session n'a pas pu être révoquée.",
    "sc.sessions.revokeOthersFailed": "Les autres sessions n'ont pas pu être révoquées.",
    "sc.sessions.emptyTitle": "Aucune session enregistrée",
    "sc.sessions.emptyBody":
      "Une session est écrite dès qu'un compte se connecte. Si cette liste est vide, le compte ne s'est pas connecté depuis l'activation du suivi des sessions.",

    /* ═════════════════════════════════════ API keys ═══════════════════════ */
    "sc.keys.lead":
      "Identifiants machine pour l'ingestion CI/CD. Seules une empreinte et un préfixe sont stockées : une clé peut être révoquée mais jamais relue.",
    "sc.keys.create": "Créer une clé",
    "sc.keys.colName": "Nom",
    "sc.keys.colPrefix": "Préfixe",
    "sc.keys.colScopes": "Portées",
    "sc.keys.colLastUsed": "Dernier usage",
    "sc.keys.colCreated": "Créée",
    "sc.keys.colState": "État",
    "sc.keys.stateActive": "Active",
    "sc.keys.stateRevoked": "Révoquée",
    "sc.keys.neverUsed": "Jamais utilisée",
    "sc.keys.revoke": "Révoquer",
    "sc.keys.revoking": "Révocation…",
    "sc.keys.revokeAria": "Révoquer la clé nommée {name}",
    "sc.keys.revokeTitle": "Révoquer cette clé ?",
    "sc.keys.revokeBody":
      "Toute chaîne d'intégration présentant encore {prefix} échouera immédiatement. Une clé révoquée ne peut pas être restaurée : créez-en une nouvelle.",
    "sc.keys.revoked": "Clé révoquée.",
    "sc.keys.revokeFailed": "La clé n'a pas pu être révoquée.",
    "sc.keys.emptyTitle": "Aucune clé d'API pour l'instant",
    "sc.keys.emptyBody":
      "Créez une clé à portée restreinte pour que votre chaîne d'intégration pousse des preuves et lise la posture sans connexion humaine.",
    "sc.keys.emptyAction": "Créer la première clé",
    "sc.keys.createTitle": "Créer une clé d'API",
    "sc.keys.createLead":
      "Accordez le jeu de portées le plus étroit dont la tâche a besoin. La clé brute est affichée une seule fois, à l'écran suivant.",
    "sc.keys.name": "Nom de la clé",
    "sc.keys.namePlaceholder": "GitHub Actions — synchronisation quotidienne de la posture",
    "sc.keys.nameRequired": "Donnez à la clé un nom que vous reconnaîtrez plus tard.",
    "sc.keys.scopes": "Portées",
    "sc.keys.scopesRequired": "Sélectionnez au moins une portée.",
    "sc.keys.scope.read": "Lire la posture",
    "sc.keys.scope.readHint": "Lire la maturité par référentiel et l'état des contrôles.",
    "sc.keys.scope.write": "Écrire des preuves",
    "sc.keys.scope.writeHint": "Rattacher des enregistrements de preuve aux contrôles.",
    "sc.keys.scope.ci": "Ingestion CI",
    "sc.keys.scope.ciHint": "Pousser les résultats de contrôles depuis une chaîne de build.",
    "sc.keys.submit": "Créer la clé",
    "sc.keys.creating": "Création…",
    "sc.keys.createFailed": "La clé n'a pas pu être créée.",
    "sc.keys.tokenTitle": "Votre nouvelle clé d'API",
    "sc.keys.tokenWarning":
      "Copiez cette clé maintenant. Elle n'est affichée qu'une fois ; ensuite seul son préfixe reste visible.",
    "sc.keys.tokenAria": "Clé d'API brute",
    "sc.keys.tokenLead":
      "La clé a été créée et elle est déjà active. Transmettez-la à la chaîne d'intégration par le coffre de secrets qu'elle utilise.",
    "sc.keys.created": "Clé {name} créée.",
    "sc.keys.done": "Terminé",

    /* ═════════════════════════════════════ audit trail ════════════════════ */
    "sc.audit.lead":
      "Chaque changement enregistré, dans l'ordre, chaque entrée portant l'empreinte SHA-256 de sa propre charge et celle de l'entrée précédente. Modifier une entrée invalide toutes les empreintes suivantes.",
    "sc.audit.filtersAria": "Filtres de la piste d'audit",
    "sc.audit.filterActor": "Acteur",
    "sc.audit.filterActorPlaceholder": "nom@entreprise.com",
    "sc.audit.filterAction": "Action",
    "sc.audit.filterActionPlaceholder": "member.invite",
    "sc.audit.filterObject": "Type de ressource",
    "sc.audit.filterObjectPlaceholder": "member",
    "sc.audit.filterFrom": "Du",
    "sc.audit.filterTo": "Au",
    "sc.audit.apply": "Appliquer les filtres",
    "sc.audit.reset": "Effacer les filtres",
    "sc.audit.colSeq": "N°",
    "sc.audit.colWhen": "Quand",
    "sc.audit.colActor": "Acteur",
    "sc.audit.colAction": "Action",
    "sc.audit.colObject": "Ressource",
    "sc.audit.colHash": "Empreinte",
    "sc.audit.inspect": "Inspecter",
    "sc.audit.inspectAria": "Inspecter la charge de l'entrée {seq}",
    "sc.audit.verify": "Vérifier la chaîne d'empreintes",
    "sc.audit.verifying": "Vérification…",
    "sc.audit.verifyOk":
      "{count} entrées vérifiées. Chaque empreinte correspond à l'entrée précédente.",
    "sc.audit.verifyOkEmpty": "La piste est vide : il n'y a rien à vérifier pour l'instant.",
    "sc.audit.verifyFailed": "La vérification de la chaîne a échoué : {reason}",
    "sc.audit.verifyBrokenAt": "Première entrée qui ne s'enchaîne pas : séquence {seq}",
    "sc.audit.verifyFailedNoReason":
      "La vérification de la chaîne a échoué sans indiquer de motif. Considérez la piste comme non vérifiée jusqu'à un nouveau contrôle.",
    "sc.audit.verifyError": "La vérification n'a pas pu être exécutée.",
    "sc.audit.exportCsv": "Exporter en CSV",
    "sc.audit.exportJson": "Exporter en JSON",
    "sc.audit.exporting": "Export…",
    "sc.audit.exported": "Export téléchargé avec les filtres en cours.",
    "sc.audit.exportFailed": "L'export n'a pas pu être téléchargé.",
    "sc.audit.range": "{from}–{to} sur {total}",
    "sc.audit.prev": "Page précédente",
    "sc.audit.next": "Page suivante",
    "sc.audit.emptyTitle": "La piste est vide",
    "sc.audit.emptyBody":
      "Les entrées apparaissent dès que quelqu'un modifie quelque chose dans cet espace. Invitez un membre ou créez une clé pour écrire la première.",
    "sc.audit.emptyFilteredTitle": "Aucune entrée ne correspond à ces filtres",
    "sc.audit.emptyFilteredBody":
      "La piste contient des entrées, mais aucune pour cet acteur, cette action, cette ressource ou cette période. Effacez les filtres pour tout voir.",
    "sc.audit.payloadEyebrow": "Entrée d'audit",
    "sc.audit.payloadTitle": "Entrée {seq}",
    "sc.audit.payloadObject": "{type} · {id}",
    "sc.audit.payloadNone": "Aucune charge n'a été stockée pour cette entrée.",
    "sc.audit.payloadLabel": "Charge utile",
    "sc.audit.hashLabel": "Empreinte",
    "sc.audit.previousHashLabel": "Empreinte précédente",
    "sc.audit.genesis": "Première entrée de la chaîne"
  },
});
