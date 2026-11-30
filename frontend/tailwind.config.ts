import type { Config } from 'tailwindcss';

/**
 * Tailwind is configured to read the design tokens, not to hold colours of its
 * own. Every entry below is `var(--token)` so that a theme switch is a change of
 * CSS custom properties and needs no rebuild, no class swap and no duplicate
 * dark: variants on every element.
 *
 * The previous config carried literal hexes (ink #0a0809, panel #171214 ...)
 * that nothing referenced and that could not follow the theme. Anything
 * genuinely theme-independent (a brand crimson that is the same in both modes)
 * stays literal; everything surface- or text-related is a token.
 */
const config: Config = {
  content: ['./app/**/*.{ts,tsx}', './components/**/*.{ts,tsx}'],
  darkMode: ['class'],
  theme: {
    extend: {
      colors: {
        canvas: 'var(--bg)',
        sunken: 'var(--bg-soft)',
        surface: 'var(--surface)',
        'surface-2': 'var(--surface-2)',
        sidebar: 'var(--sidebar)',
        line: 'var(--line)',
        'line-soft': 'var(--line-soft)',
        ink: 'var(--text)',
        dim: 'var(--text-dim)',
        mute: 'var(--text-mute)',
        accent: 'var(--accent)',
        'accent-hover': 'var(--accent-hover)',
        'accent-lit': 'var(--accent-lit)',
        ok: 'var(--ok)',
        warn: 'var(--warn)',
        bad: 'var(--bad)',
        info: 'var(--info)',
        // LITERAL brand values are wrong by construction in a token-based theme: `brand.crimson`
        // used to be #DC2626 while `--accent` was #8b1e2d, so `text-brand-crimson` and
        // `text-accent` rendered DIFFERENT reds depending on which a developer reached for.
        // The brief mandates #8B1E2D, and light mode already used it -- the literal was stale.
        // These now resolve through the CSS variables, so a colour decision happens in ONE place
        // and Light/Dark parity is automatic.
        brand: {
          crimson: 'var(--accent)',
          deep: 'var(--accent-deep, var(--accent-hover))',
          bright: 'var(--accent-lit)',
        },
      },
      fontFamily: {
        sans: ['var(--font-sans)', 'ui-sans-serif', 'system-ui', 'sans-serif'],
        mono: ['var(--font-mono)', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'monospace'],
      },
      borderRadius: {
        token: 'var(--radius)',
        'token-sm': 'var(--radius-sm)',
      },
      boxShadow: {
        e1: 'var(--shadow-1)',
        e2: 'var(--shadow-2)',
        e3: 'var(--shadow-3)',
        glow: 'var(--shadow-glow)',
      },
      maxWidth: {
        shell: '1240px',
        wide: '1440px',
      },
      keyframes: {
        'fade-up': {
          from: { opacity: '0', transform: 'translateY(8px)' },
          to: { opacity: '1', transform: 'none' },
        },
        'scale-in': {
          from: { opacity: '0', transform: 'scale(.97)' },
          to: { opacity: '1', transform: 'none' },
        },
        marquee: {
          from: { transform: 'translateX(0)' },
          to: { transform: 'translateX(-50%)' },
        },
      },
      animation: {
        'fade-up': 'fade-up .35s cubic-bezier(.2,.8,.2,1) both',
        'scale-in': 'scale-in .2s cubic-bezier(.2,.8,.2,1) both',
        marquee: 'marquee 42s linear infinite',
      },
    },
  },
  plugins: [],
};
export default config;
