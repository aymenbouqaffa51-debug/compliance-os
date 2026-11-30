/**
 * The three-step B2B onboarding wizard (`/register`).
 *
 * WHY A DEDICATED MODULE
 * The wizard is a complete surface: three step titles, seven job titles, three password
 * rules, a framework picker and a resend block. Appending ~45 keys to `auth`/`login`
 * would make two screens share one namespace and neither readable.
 *
 * TRANSLATION RULES APPLIED HERE
 *   * `ob.employees` is a SUFFIX ("employees"), not a sentence, because it is appended to
 *     a size band ("51-200 employees"). French needs the same construction.
 *   * `ob.resendIn` takes a count. Both languages use the numeral directly; neither needs
 *     a plural form because the unit is "seconds", which is invariant in this position.
 *   * Every error names what failed. "Something went wrong" is not translated here
 *     because it should not exist in either language.
 */

import { defineMessagesRtl } from "./define";

export const onboarding = defineMessagesRtl({
  en: {
    /* ── shell ── */
    "ob.progress": "Signup progress",
    "ob.haveAccount": "Already have an account?",
    "ob.stepIdentity": "Your details",
    "ob.stepOrg": "Organisation",
    "ob.stepVerify": "Verify",
    "ob.continue": "Continue",
    "ob.back": "Back",
    "ob.choose": "Choose…",
    "ob.show": "Show",
    "ob.hide": "Hide",

    /* ── step 1 ── */
    "ob.title1": "Create your account",
    "ob.sub1": "Tell us who you are, so the workspace is yours from the first screen.",
    "ob.firstName": "First name",
    "ob.lastName": "Last name",
    "ob.workEmail": "Work email",
    "ob.workEmailHint": "We send a confirmation link here. Use your company address.",
    "ob.jobTitle": "Your role",
    "ob.password": "Password",

    /* ── job titles ── */
    "ob.job.ciso": "CISO / Security Lead",
    "ob.job.cto": "CTO / Engineering Lead",
    "ob.job.security_lead": "Security Engineer",
    "ob.job.compliance_manager": "Compliance Manager",
    "ob.job.dpo": "Data Protection Officer",
    "ob.job.founder": "Founder / Executive",
    "ob.job.other": "Other",

    /* ── password rules ── */
    "ob.pw.len": "10+ characters",
    "ob.pw.letter": "a letter",
    "ob.pw.digit": "a number",

    /* ── step 2 ── */
    "ob.title2": "Your organisation",
    "ob.sub2": "This determines which standards and legal mappings apply to you.",
    "ob.companyName": "Legal company name",
    "ob.companyNameHint": "As registered — this appears on audit documents.",
    "ob.workspaceName": "Workspace name",
    "ob.workspaceNameHint": "Defaults to your legal company name; you can use a shorter working name.",
    "ob.workspaceNameInvalid": "Workspace name must contain at least 2 characters.",
    "ob.legalNameInvalid": "Legal company name must contain at least 2 characters.",
    "ob.devVerifyLink": "Open local development verification link",
    "ob.companySize": "Company size",
    "ob.employees": "employees",
    "ob.country": "Country / jurisdiction",
    "ob.phone": "Mobile number",
    "ob.phoneHint": "Optional. Used for SMS two-factor if you enable it.",
    "ob.dialCode": "Country dialling code",
    "ob.frameworks": "Target frameworks",
    "ob.frameworksHint":
      "Pick what you are pursuing. Only frameworks with a real control set are listed — a reference-only standard cannot be assessed.",
    "ob.frameworksUnavailable":
      "The framework list could not load. Check your connection and reload; your other details are not lost.",
    "ob.controls": "controls",
    "ob.selected": "selected",
    "ob.frameworkSelectionCount": "{count} of {max} included frameworks selected",
    "ob.frameworkSelectionLimit": "Your trial plan includes up to {max} frameworks. Remove one selection before choosing another.",
    "ob.createAccount": "Create account",
    "ob.creating": "Creating…",

    /* ── step 3 ── */
    "ob.createdTitle": "Account created",
    "ob.checkInbox": "We sent a confirmation link to {email}. Open it to activate the workspace.",
    "ob.whyVerify":
      "We verify the address before granting access because an unverified signup could claim an address that belongs to someone else. The link is single-use and expires.",
    "ob.resend": "Resend confirmation email",
    "ob.sending": "Sending…",
    "ob.resendIn": "Resend available in {seconds}s",
    "ob.resent": "A new link is on its way. The previous one is now invalid.",
    "ob.resendFailed": "The email could not be sent. Try again in a moment.",
    "ob.goSignIn": "Go to sign in",

    /* ── errors ── */
    "ob.emailTaken":
      "That email already has an account. Sign in instead, or use the password reset if you cannot get in.",
    "ob.invalidInput":
      "Some details were rejected. Check the phone number, company size and country, then try again.",
    "ob.throttled": "Too many attempts. Wait a minute before trying again.",
    "ob.genericError": "The account could not be created. Try again.",
  },

  fr: {
    /* ── shell ── */
    "ob.progress": "Progression de l’inscription",
    "ob.haveAccount": "Vous avez déjà un compte ?",
    "ob.stepIdentity": "Vos informations",
    "ob.stepOrg": "Organisation",
    "ob.stepVerify": "Vérification",
    "ob.continue": "Continuer",
    "ob.back": "Retour",
    "ob.choose": "Choisir…",
    "ob.show": "Afficher",
    "ob.hide": "Masquer",

    /* ── step 1 ── */
    "ob.title1": "Créez votre compte",
    "ob.sub1": "Dites-nous qui vous êtes, pour que l’espace soit le vôtre dès le premier écran.",
    "ob.firstName": "Prénom",
    "ob.lastName": "Nom",
    "ob.workEmail": "E-mail professionnel",
    "ob.workEmailHint": "Nous y envoyons un lien de confirmation. Utilisez votre adresse d’entreprise.",
    "ob.jobTitle": "Votre fonction",
    "ob.password": "Mot de passe",

    /* ── job titles ── */
    "ob.job.ciso": "RSSI / Responsable sécurité",
    "ob.job.cto": "CTO / Responsable technique",
    "ob.job.security_lead": "Ingénieur sécurité",
    "ob.job.compliance_manager": "Responsable conformité",
    "ob.job.dpo": "Délégué à la protection des données",
    "ob.job.founder": "Fondateur / Dirigeant",
    "ob.job.other": "Autre",

    /* ── password rules ── */
    "ob.pw.len": "10 caractères ou plus",
    "ob.pw.letter": "une lettre",
    "ob.pw.digit": "un chiffre",

    /* ── step 2 ── */
    "ob.title2": "Votre organisation",
    "ob.sub2": "Cela détermine les normes et les correspondances juridiques qui s’appliquent.",
    "ob.companyName": "Raison sociale",
    "ob.companyNameHint": "Telle que déclarée — elle apparaît sur les documents d’audit.",
    "ob.workspaceName": "Nom de l’espace de travail",
    "ob.workspaceNameHint": "Par défaut, la raison sociale ; vous pouvez choisir un nom d’usage plus court.",
    "ob.workspaceNameInvalid": "Le nom de l’espace doit contenir au moins 2 caractères.",
    "ob.legalNameInvalid": "La raison sociale doit contenir au moins 2 caractères.",
    "ob.devVerifyLink": "Ouvrir le lien de vérification local",
    "ob.companySize": "Taille de l’entreprise",
    "ob.employees": "salariés",
    "ob.country": "Pays / juridiction",
    "ob.phone": "Numéro de mobile",
    "ob.phoneHint": "Facultatif. Utilisé pour la double authentification par SMS.",
    "ob.dialCode": "Indicatif téléphonique",
    "ob.frameworks": "Référentiels visés",
    "ob.frameworksHint":
      "Choisissez ce que vous visez. Seuls les référentiels dotés d’un jeu de contrôles réel sont proposés — une norme de référence seule ne peut pas être évaluée.",
    "ob.frameworksUnavailable":
      "La liste des référentiels n’a pas pu être chargée. Vérifiez votre connexion et rechargez ; vos autres informations sont conservées.",
    "ob.controls": "contrôles",
    "ob.selected": "sélectionné(s)",
    "ob.frameworkSelectionCount": "{count} sur {max} référentiels inclus sélectionnés",
    "ob.frameworkSelectionLimit": "Votre offre d’essai inclut jusqu’à {max} référentiels. Retirez une sélection avant d’en choisir un autre.",
    "ob.createAccount": "Créer le compte",
    "ob.creating": "Création…",

    /* ── step 3 ── */
    "ob.createdTitle": "Compte créé",
    "ob.checkInbox": "Nous avons envoyé un lien de confirmation à {email}. Ouvrez-le pour activer l’espace.",
    "ob.whyVerify":
      "Nous vérifions l’adresse avant d’accorder l’accès, car une inscription non vérifiée pourrait revendiquer une adresse appartenant à quelqu’un d’autre. Le lien est à usage unique et expire.",
    "ob.resend": "Renvoyer l’e-mail de confirmation",
    "ob.sending": "Envoi…",
    "ob.resendIn": "Renvoi possible dans {seconds} s",
    "ob.resent": "Un nouveau lien est en route. Le précédent est désormais invalide.",
    "ob.resendFailed": "L’e-mail n’a pas pu être envoyé. Réessayez dans un instant.",
    "ob.goSignIn": "Aller à la connexion",

    /* ── errors ── */
    "ob.emailTaken":
      "Cette adresse possède déjà un compte. Connectez-vous, ou utilisez la réinitialisation du mot de passe si vous n’y parvenez pas.",
    "ob.invalidInput":
      "Certaines informations ont été refusées. Vérifiez le numéro de téléphone, la taille de l’entreprise et le pays, puis réessayez.",
    "ob.throttled": "Trop de tentatives. Patientez une minute avant de réessayer.",
    "ob.genericError": "Le compte n’a pas pu être créé. Réessayez.",
  },
  ar: {
    "ob.progress": "تقدّم التسجيل",
    "ob.haveAccount": "هل لديك حساب بالفعل؟",
    "ob.stepIdentity": "بياناتك",
    "ob.stepOrg": "المؤسسة",
    "ob.stepVerify": "التحقق",
    "ob.continue": "متابعة",
    "ob.back": "رجوع",
    "ob.choose": "اختر…",
    "ob.show": "إظهار",
    "ob.hide": "إخفاء",
    "ob.title1": "أنشئ حسابك",
    "ob.sub1": "أخبرنا من أنت لتكون مساحة العمل ملكاً لك منذ الشاشة الأولى.",
    "ob.firstName": "الاسم الأول",
    "ob.lastName": "اسم العائلة",
    "ob.workEmail": "البريد الإلكتروني للعمل",
    "ob.workEmailHint": "سنرسل رابط التأكيد إلى هذا العنوان. استخدم عنوان شركتك.",
    "ob.jobTitle": "دورك الوظيفي",
    "ob.password": "كلمة المرور",
    "ob.job.ciso": "مسؤول أمن المعلومات / قائد الأمن",
    "ob.job.cto": "المدير التقني / قائد الهندسة",
    "ob.job.security_lead": "مهندس أمن",
    "ob.job.compliance_manager": "مدير الامتثال",
    "ob.job.dpo": "مسؤول حماية البيانات",
    "ob.job.founder": "المؤسس / المدير التنفيذي",
    "ob.job.other": "أخرى",
    "ob.pw.len": "10 أحرف أو أكثر",
    "ob.pw.letter": "حرف واحد",
    "ob.pw.digit": "رقم واحد",
    "ob.title2": "مؤسستك",
    "ob.sub2": "تحدد هذه المعلومات المعايير والمواءمات القانونية التي تنطبق عليك.",
    "ob.companyName": "الاسم القانوني للشركة",
    "ob.companyNameHint": "كما هو مسجل رسمياً — سيظهر هذا الاسم في مستندات التدقيق.",
    "ob.workspaceName": "اسم مساحة العمل",
    "ob.workspaceNameHint": "يُستخدم اسم الشركة القانوني افتراضياً؛ ويمكنك اختيار اسم تشغيلي أقصر.",
    "ob.workspaceNameInvalid": "يجب ألا يقل اسم مساحة العمل عن حرفين.",
    "ob.legalNameInvalid": "يجب ألا يقل الاسم القانوني للشركة عن حرفين.",
    "ob.devVerifyLink": "افتح رابط التحقق الخاص بالتطوير المحلي",
    "ob.companySize": "حجم الشركة",
    "ob.employees": "موظفون",
    "ob.country": "البلد / الولاية القضائية",
    "ob.phone": "رقم الهاتف المحمول",
    "ob.phoneHint": "اختياري. يُستخدم للمصادقة الثنائية عبر الرسائل النصية عند تفعيلها.",
    "ob.dialCode": "رمز الاتصال الدولي",
    "ob.frameworks": "الأطر المستهدفة",
    "ob.frameworksHint": "اختر الأطر التي تسعى إلى تطبيقها. لا تظهر إلا الأطر التي تملك مجموعة ضوابط فعلية — فلا يمكن تقييم معيار مرجعي فقط.",
    "ob.frameworksUnavailable": "تعذّر تحميل قائمة الأطر. تحقق من الاتصال وأعد التحميل؛ لن تُفقد بقية بياناتك.",
    "ob.controls": "ضوابط",
    "ob.selected": "محدد",
    "ob.frameworkSelectionCount": "تم تحديد {count} من أصل {max} إطاراً مشمولاً",
    "ob.frameworkSelectionLimit": "تتضمن خطتك التجريبية ما يصل إلى {max} أطر. أزل أحد الاختيارات قبل إضافة إطار آخر.",
    "ob.createAccount": "إنشاء الحساب",
    "ob.creating": "جارٍ الإنشاء…",
    "ob.createdTitle": "تم إنشاء الحساب",
    "ob.checkInbox": "أرسلنا رابط تأكيد إلى {email}. افتحه لتفعيل مساحة العمل.",
    "ob.whyVerify": "نتحقق من عنوان البريد قبل منح الوصول لأن التسجيل غير المتحقق منه قد ينتحل عنواناً يخص شخصاً آخر. الرابط يُستخدم مرة واحدة وتنتهي صلاحيته.",
    "ob.resend": "إعادة إرسال رسالة التأكيد",
    "ob.sending": "جارٍ الإرسال…",
    "ob.resendIn": "يمكن إعادة الإرسال خلال {seconds} ثانية",
    "ob.resent": "الرابط الجديد في طريقه إليك. أُبطل الرابط السابق.",
    "ob.resendFailed": "تعذر إرسال البريد الإلكتروني. حاول مرة أخرى بعد قليل.",
    "ob.goSignIn": "الانتقال إلى تسجيل الدخول",
    "ob.emailTaken": "يوجد حساب مرتبط بهذا البريد الإلكتروني بالفعل. سجّل الدخول أو استخدم إعادة تعيين كلمة المرور إن تعذر ذلك.",
    "ob.invalidInput": "رُفضت بعض البيانات. تحقق من رقم الهاتف وحجم الشركة والبلد ثم أعد المحاولة.",
    "ob.throttled": "محاولات كثيرة. انتظر دقيقة قبل المحاولة مجدداً.",
    "ob.genericError": "تعذر إنشاء الحساب. حاول مرة أخرى.",
  },

});
