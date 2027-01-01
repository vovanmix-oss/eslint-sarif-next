# eslint-sarif-next

Modern ESLint v8, v9, and v10 flat-config **OASIS SARIF 2.1.0** formatter and streaming CLI built on [`ci-report-kit`](https://github.com/vovanmix-oss/ci-report-kit), replacing frozen `@microsoft/eslint-formatter-sarif`:

- **Zero `eslint` runtime dependency**: Drops cleanly into ESLint v9 and v10 flat configs without peer-dependency conflicts or pulling a 13 MB duplicated ESLint tree ([`microsoft/sarif-js-sdk#91`](https://github.com/microsoft/sarif-js-sdk/issues/91)).
- **Streaming Monorepo Writer (`streamEslintToSarif`)**: Writes SARIF chunks directly to `Writable` streams with backpressure handling so 100,000-finding monorepo scans never crash with V8 `RangeError: Invalid string length` ([`microsoft/sarif-js-sdk#44`](https://github.com/microsoft/sarif-js-sdk/issues/44)).
- **Full SARIF 2.1.0 Fidelity**: Preserves `rulesMeta` (`helpUri`, `shortDescription`, rule tags), inline ESLint `suppressedMessages` (`kind: "inSource", status: "accepted"`), byte-range `fix` -> 1-indexed line/column `Fix` replacements, fatal parse error `invocations`, and GitHub Code Scanning `primaryLocationLineHash` partial fingerprints.

## Usage

```bash
# Direct ESLint v9/v10 formatter
npx eslint . -f eslint-sarif-next -o results.sarif

# Stream large ESLint JSON reports without memory blowups
npx eslint . -f json | npx eslint-sarif-next - -o results.sarif --validate
```

## Reproducible 25,000-Finding Streaming Benchmark (`npm run verify:real`)

Verify backpressure-safe 25,000-finding monorepo SARIF 2.1.0 streaming throughput and bounded heap usage locally in one command:

```bash
npm run build && npm run verify:real
```

## License

MIT
