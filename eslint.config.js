// Shared ESLint flat config for every TypeScript package (each runs `eslint .` from its own folder).
import js from '@eslint/js';
import globals from 'globals';
import tseslint from 'typescript-eslint';

export default tseslint.config(
  { ignores: ['**/dist/**', '**/node_modules/**', '**/coverage/**'] },
  js.configs.recommended,
  ...tseslint.configs.recommendedTypeChecked,
  {
    languageOptions: {
      globals: globals.node,
      parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname },
    },
    rules: {
      // Never let a promise (an approval, a pipe call) fail silently.
      '@typescript-eslint/no-floating-promises': 'error',
      // stdout carries MCP protocol messages; log to stderr with console.error only.
      'no-console': ['error', { allow: ['error'] }],
    },
  },
  {
    files: ['**/*.js', '**/*.mjs'],
    ...tseslint.configs.disableTypeChecked,
  },
  {
    files: ['apps/desktop/src/**/*.ts', 'apps/extension/src/**/*.ts'],
    languageOptions: {
      globals: { ...globals.browser },
    },
  },
);
