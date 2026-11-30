/**
 * Pre-paint bootstrap.
 *
 * Plain strings in a module WITHOUT "use client", because the root layout is a
 * server component and Next 14 turns every export of a client module into a
 * client reference when the server imports it — which cannot be stringified into
 * <script> and fails at build time.
 *
 * THEME, NOT A MEDIA QUERY.
 * `<html class="dark">` is the switch; the light palette is the `:root` default.
 * A media query would hand the decision to the OS alone, and an operator on a
 * light-themed laptop must still be able to run the dark workspace and have that
 * choice persist. The OS preference is consulted exactly once: as the starting
 * value for a visitor with no stored choice. Dark is the brand default per the
 * launch design, so a first-time visitor gets the light enterprise workspace.
 * A saved dark preference is always respected.
 *
 * WHY INLINE AND WHY SYNCHRONOUS.
 * A React effect runs AFTER first paint, so a light-mode user would see one frame
 * of the dark canvas — the classic flash. A synchronous <head> script sets class
 * and lang before the body is parsed, so there is nothing to flash. It is
 * deliberately tiny, dependency-free, and wrapped in try/catch: localStorage
 * throws in some private-browsing modes, and a broken preference must never stop
 * the page from rendering.
 */

export const THEME_KEY = "kratos-theme";
export const LOCALE_KEY = "kratos-locale";

/** Must stay in sync with LOCALES in lib/i18n.ts. */
const SHIPPED_LOCALES = ["en", "fr", "ar"] as const;

/**
 * Stored choice > light (enterprise default).
 *
 * `colorScheme` is set as well as the class: it drives native scrollbars, form
 * controls and the browser's own chrome, which a class alone does not reach.
 */
export function themeBootstrapScript(): string {
  return `(function(){try{
    var k='${THEME_KEY}';
    var s=localStorage.getItem(k);
    var t=(s==='light'||s==='dark')?s:'light';
    var r=document.documentElement;
    r.classList.toggle('dark', t==='dark');
    r.style.colorScheme=t;
  }catch(e){try{document.documentElement.classList.remove('dark');document.documentElement.style.colorScheme='light';}catch(_){}}})();`;
}

/**
 * Locale: stored choice > first shipped language in the browser's list > English.
 * `lang` additionally drives hyphenation, spellcheck and screen-reader voice, so
 * getting it right before paint is worth the inline bytes.
 */
export function localeBootstrapScript(): string {
  return `(function(){try{
    var k='${LOCALE_KEY}';
    var shipped=${JSON.stringify(SHIPPED_LOCALES)};
    var cookie=(document.cookie||'').split(';').map(function(x){return x.trim();}).find(function(x){return x.indexOf(k+'=')===0;});
    var c=cookie?cookie.slice(k.length+1):null;
    var s=localStorage.getItem(k);
    var l=(c&&shipped.indexOf(c)>=0)?c:((s&&shipped.indexOf(s)>=0)?s:null);
    if(!l){
      var langs=(navigator.languages&&navigator.languages.length)?navigator.languages:[navigator.language||''];
      for(var i=0;i<langs.length;i++){
        var b=(langs[i]||'').toLowerCase().split('-')[0];
        if(shipped.indexOf(b)>=0){l=b;break;}
      }
    }
    if(!l)l='en';
    var meta={en:{tag:'en',dir:'ltr'},fr:{tag:'fr-MA',dir:'ltr'},ar:{tag:'ar-MA',dir:'rtl'}};
    var r=document.documentElement;
    r.setAttribute('lang',meta[l].tag);
    r.setAttribute('dir',meta[l].dir);
  }catch(e){}})();`;
}
