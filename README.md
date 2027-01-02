# eslint-sarif-next

Modern ESLint v8, v9, and v10 flat-config **OASIS SARIF 2.1.0** formatter and streaming SARIF writer CLI built on [`ci-report-kit`](https://github.com/vovanmix-oss/ci-report-kit), replacing `@microsoft/eslint-formatter-sarif` (unreleased on npm since `v3.1.0` in April 2024 and locked to legacy ESLint dependencies):

- **Zero `eslint` runtime dependency**: Drops cleanly into ESLint v9 and v10 flat configs without peer-dependency conflicts or pulling a duplicated ESLint dependency tree ([`microsoft/sarif-js-sdk#91`](https://github.com/microsoft/sarif-js-sdk/issues/91)).
- **Streaming Monorepo SARIF Writer (`streamEslintToSarif`)**: Streams SARIF result chunks directly to `Writable` sinks with backpressure handling so 100,000-finding monorepo SARIF serializations avoid V8 `JSON.stringify` `RangeError: Invalid string length` ([`microsoft/sarif-js-sdk#44`](https://github.com/microsoft/sarif-js-sdk/issues/44)).
- **Full SARIF 2.1.0 Fidelity**: Preserves `rulesMeta` (`helpUri` validated for HTTP/HTTPS, `shortDescription`, `security-severity`, rule tags), inline ESLint `suppressedMessages` (`kind: "inSource", status: "accepted"` + `SARIF_ESLINT_IGNORE_SUPPRESSED`), autofix & `suggestions` 1-indexed line/column `Fix` replacements, fatal parse error `invocations`, and GitHub Code Scanning `primaryLocationLineHash` partial fingerprints.

## Usage

```bash
# Direct ESLint v8/v9/v10 formatter (file path avoids ESLint's eslint-formatter-* prefix rule)
npx eslint . -f ./node_modules/eslint-sarif-next/dist/index.js -o results.sarif

# Convert ESLint JSON reports via streaming SARIF output writer
npx eslint . -f json | npx eslint-sarif-next - -o results.sarif --validate
```

## Reproducible 25,000-Finding Streaming Benchmark (`npm run verify:real`)

Verify backpressure-safe 25,000-finding monorepo SARIF 2.1.0 streaming throughput and bounded heap usage locally in one command:

```bash
npm run build && npm run verify:real
```

## License

MIT
