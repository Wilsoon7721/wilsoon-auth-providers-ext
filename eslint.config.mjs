import wilsoonConfig from '@wilsoon/eslint-config/eslint';

export default [
  { ignores: ['**/dist/', '**/node_modules/', '**/.turbo/'] },
  ...wilsoonConfig,
  {
    // Its autofix makes `beforeAll` return the assignment, which vitest rejects as a cleanup callback.
    files: ['**/test/**'],
    rules: { 'local/concise-arrow-body': 'off' }
  }
];
