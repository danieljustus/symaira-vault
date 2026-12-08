const tseslint = require("@typescript-eslint/eslint-plugin");
const parser = require("@typescript-eslint/parser");

// Flat config for ESLint 9 and later. Replaces the retired .eslintrc.cjs so the
// editor workspaces stop pulling the ESLint 8 / rimraf 3 / glob 7 chain (glob 7
// has no patched release; GHSA-c6wh-w8c3-cv3g).
module.exports = [
  {
    ignores: ["**/out/**", "**/node_modules/**"],
  },
  {
    files: ["**/*.ts"],
    languageOptions: {
      parser,
      ecmaVersion: "latest",
      sourceType: "module",
    },
    plugins: {
      "@typescript-eslint": tseslint,
    },
    rules: {
      // TS equivalents: noUnusedLocals/noUnusedParameters and noFallthroughCasesInSwitch.
      // Lint also covers Jest files, which the shared tsc builds exclude.
      "@typescript-eslint/no-unused-vars": [
        "error",
        { argsIgnorePattern: "^_" },
      ],
      "no-fallthrough": "error",
      // Complements noImplicitAny by rejecting explicit any annotations.
      "@typescript-eslint/no-explicit-any": "error",
      // Small core rules without direct TypeScript compiler switches.
      eqeqeq: "error",
      "no-debugger": "error",
      "no-empty": "error",
    },
  },
];
