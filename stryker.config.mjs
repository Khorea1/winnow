// Mutation testing for the pure, security/health-critical modules.
// The test runner is node's built-in runner via tsx, driven through
// Stryker's command runner with only the test files that cover the
// mutated modules — the full suite per mutant would be too slow.
export default {
  packageManager: 'npm',
  testRunner: 'command',
  commandRunner: {
    command:
      'npx tsx --test src/__tests__/ssrf.test.ts src/__tests__/dns-pinning.test.ts src/__tests__/health.test.ts src/__tests__/redact.test.ts src/__tests__/unit.test.ts',
  },
  mutate: ['src/proxy/ssrf.ts', 'src/health/classify.ts', 'src/proxy/redact.ts'],
  reporters: ['clear-text', 'progress', 'json'],
  jsonReporter: { fileName: 'reports/mutation/mutation.json' },
  coverageAnalysis: 'off',
  concurrency: 4,
  timeoutMS: 60000,
  // A 70% floor sits between the 62% baseline and the current ~76%, so the
  // census cannot silently regress to the pre-test state.
  thresholds: { high: 90, low: 70, break: 70 },
  // TypeScript 7 removed APIs Stryker's sandbox preprocessors rely on
  // (ts.parseConfigFileTextToJson); mutate in place and skip type-check
  // disabling. tsx transpiles without type checking anyway. scripts/mutation.mjs
  // (npm run test:mutation) snapshots and restores the mutate targets so a
  // killed run cannot leave mutated code in the tree.
  inPlace: true,
  disableTypeChecks: false,
};
