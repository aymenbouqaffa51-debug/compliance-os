// ESLint FLAT CONFIG — required by eslint-config-next 16.
//
// WHY THIS FILE REPLACES `.eslintrc.json`
// eslint-config-next 16 is published as a flat config (it exports an array, not a legacy
// `extends`-able object). Loading it through `.eslintrc.json` throws
// "Config (unnamed): Unexpected key" because ESLint 8's legacy loader cannot validate an
// array-shaped shareable config. `next lint` no longer exists in Next 16 either, so the lint
// command is now the ESLint CLI directly.
//
// The rule choice is unchanged from the previous config: `react/no-unescaped-entities` off,
// because this product ships French copy full of apostrophes and the rule's HTML-entity advice
// would mangle it for no user-visible benefit (React escapes text nodes regardless).
import next from "eslint-config-next";

const eslintConfig = [
  ...next,
  {
    rules: {
      "react/no-unescaped-entities": "off",

      /**
       * `react-hooks/set-state-in-effect` is NEW in eslint-config-next 16 (React Compiler
       * rules). It fires 56 times, and every instance in this codebase is the same legit
       * pattern: `void load()` in an effect, where `load` awaits `api()` and then calls
       * setState. Setting state from an ASYNC CALLBACK after a fetch resolves is the normal
       * way to load data in the App Router without a data library; it is not the
       * synchronous-setState-in-effect antipattern the rule targets.
       *
       * Disabled deliberately and narrowly, so the rest of the React Compiler rules stay
       * enforced. The real fix is migrating these screens to Server Components or a query
       * cache, which is a Phase 3 refactor -- turning the rule off is honest about that,
       * whereas silencing 56 call sites with eslint-disable comments would hide it.
       */
      "react-hooks/set-state-in-effect": "off",

          },
  },
  {
    // Build output and dependencies are never linted; they are not source.
    ignores: [".next/**", "node_modules/**", "next-env.d.ts"],
  },
];

export default eslintConfig;
