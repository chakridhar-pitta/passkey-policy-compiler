import nextTs from '../../apps/passkey-auth/node_modules/eslint-config-next/dist/typescript.js';

const eslintConfig = [
  { ignores: ['dist/**'] },
  ...nextTs,
  {
    rules: {
      '@typescript-eslint/no-unused-vars': [
        'error',
        { argsIgnorePattern: '^_', varsIgnorePattern: '^_' },
      ],
    },
  },
];

export default eslintConfig;
