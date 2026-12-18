# Changelog

## 4.0.2 (18.12.2026)

- Upgrade vitest 5.0 → 5.1, prettier 3.9 → 3.10, eslint-config-prettier 10.1 → 10.2
- Upgrade @types/node 22.20.5 → 22.20.8 
- Upgrade bson 7.3 → 7.4
- Refresh lockfile: eslint 10.12 → 10.17, typescript-eslint 8.71 → 8.76, vite 8.3 → 8.4

## 4.0.1 (15.10.2026)

- Upgrade vitest 4 → 5, vite 8.2 → 8.3
- Upgrade @types/node 22.20.1 → 22.20.5 (kept on the 22.x line to match the minimum supported Node version)
- Refresh lockfile: eslint 10.8 → 10.12, typescript-eslint 8.67 → 8.71, prettier 3.9.6 → 3.9.10
- Fix high-severity `npm audit` advisories in `brace-expansion` (dev-only, via eslint) by updating it 5.0.9 → 5.0.12
- Deny the `fsevents` install script via `allowScripts` in `package.json` to silence npm's install-scripts warning (it ships a prebuilt binary, so no script needs to run)

## 4.0.0 (19.08.2026)

- **BREAKING**: Replaced `node-forge` with native WebCrypto (`globalThis.crypto.subtle`) for every cryptographic primitive — AES-256-GCM, PBKDF2-HMAC-SHA256, RSA-OAEP, RSA-PKCS1v15/SHA-256 signing, HMAC-SHA256, and random byte generation. `node-forge` and `@types/node-forge` are no longer dependencies. Verified byte-for-byte compatible with the Ruby and Elixir cryppo ports against the full `compat.json` fixture suite.
- As a consequence of using `crypto.subtle` directly, this now requires browser support for the Web Crypto API. In practice this is essentially every browser in current use — it only excludes browsers a decade or more old (and Internet Explorer, which was never fully supported). See the README's Requirements section for details.
  - Chrome/Edge ≥37 (Aug 2014)
  - Firefox ≥34 (Dec 2014)
  - Safari/iOS Safari ≥11 (Sept 2017)
  - Android ≥5.0 (Nov 2014)
- On Node, `crypto.subtle` has been a stable, unflagged global since Node 19 (Oct 18, 2022) — comfortably below this package's existing `>=22.0.0` requirement, so nothing changes there.
- **BREAKING**: The following functions are now `async` (return a `Promise`) since WebCrypto's API is Promise-based, where they were previously synchronous:
  - `signWithPrivateKey`
  - `verifyWithPublicKey`
  - `keyLengthFromPublicKeyPem`
  - `keyLengthFromPrivateKeyPem`
  - `hmacSha256Digest`
  - `encryptWithKeyUsingArtefacts`
  - `decryptWithKeyUsingArtefacts`
- **BREAKING**: Removed `encryptPrivateKeyWithPassword` and the `password` parameter from `decryptWithPrivateKey`/`decryptSerializedWithPrivateKey`. This password-protected an RSA private key PEM as a PKCS#8 `EncryptedPrivateKeyInfo`/PBES2 structure, which WebCrypto has no API to build or parse. Neither the Ruby (`cryppo`) nor Elixir (`cryppo_ex`) port has an equivalent feature, so this was cryppo-js-only with no cross-port interop to preserve.
- Added a [Claude Code](https://claude.com/claude-code) skill (`.claude/skills/cryppo-migrate-v3-to-v4/SKILL.md`, shipped in the published package) that automates the mechanical parts of upgrading a consumer codebase from v3 to v4 — adding `await` at the newly-async call sites and flagging removed-password-feature usages for manual review. See the README's "Upgrading from v3 to v4" section.
- Production bundle size (this package's `dist/esm` bundled and minified, as a consumer's bundler would) is ~57% smaller (~54% smaller gzipped).
- Every cryptographic primitive is now substantially faster than the previous node-forge implementation (typically 5-150x, depending on the primitive and payload size) — see [`docs/webcrypto-vs-node-forge-benchmarks.md`](docs/webcrypto-vs-node-forge-benchmarks.md) for detailed numbers.
- Typescript upgraded from 5.9.3 to 6.0.3

## 3.0.2 (14.08.2026)

- README.md improved: fixed inaccurate/broken code examples, added Installation, Requirements, License, and API overview sections
- Upgrade vitest 3 → 4, vite 7 → 8
- Upgrade eslint 9 → 10, @eslint/js 9 → 10, typescript-eslint 8.55 → 8.67
- Rename `vite.config.ts` → `vite.config.mts` to avoid a Vite 8 deprecation warning about loading ESM config as CommonJS
- Fix `SerializationFormat` and `EncodingVersions` not being exported from the package root (#38)
- Fix `IEncryptionOptions` being defined twice with incompatible shapes, breaking imports for `decryptWithKeyUsingArtefacts`'s options type; it now uses the existing `IEncryptionArtifacts` type (#35)

## 3.0.1 (07.03.2026)

- Fix published Node ESM output
- Add dist package metadata generation required for valid dual CJS + ESM package output

## 3.0.0 (13.02.2026)

- **BREAKING**: Minimum Node.js version raised from 12.4 to 22
- Upgrade TypeScript 3.9 → 5.9
- Replace bili/rollup build with dual CJS + ESM tsc output
- Upgrade node-forge 0.10.0 → 1.3.x
- Upgrade bson 4 → 7, yaml 1 → 2, buffer 5 → 6
- Replace Jest + ts-jest with Vitest (native TypeScript support via Vite)
- Upgrade Prettier 2 → 3
- Replace TSLint (deprecated) with ESLint 9 flat config
- Remove Karma browser test runner (deprecated since Apr 2023, no longer maintained; all crypto logic uses node-forge which is pure JS — Vitest covers all code paths)
- Update GitHub Actions to v4, Node 22
