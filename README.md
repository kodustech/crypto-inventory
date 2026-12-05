# Crypto Inventory

[![Test](https://github.com/kodustech/crypto-inventory/actions/workflows/test.yml/badge.svg)](https://github.com/kodustech/crypto-inventory/actions/workflows/test.yml)

Find RSA and elliptic-curve cryptography in source code across 14 languages. Use the file and line evidence to investigate key generation, signing and key exchange when planning a post-quantum migration.

The CLI runs locally after installation. It reads the target as data, never runs its code and sends no scan data to a server. All rules, parsers and tests run without an account or an API key.

## Quick start

Install Node.js 22.8 or newer, then run:

```sh
git clone https://github.com/kodustech/crypto-inventory.git
cd crypto-inventory
npm ci --ignore-scripts
node cli.js /path/to/project
```

For example, scanning a Python file that calls `rsa.generate_private_key(...)` on line 12 produces:

```text
src/keys.py:12 api-call rsa.generate_private_key RSA
```

Omit the directory to scan the current working directory. Use `--json` for a machine-readable report and `--fail-on-findings` for a CI gate. A completed scan exits with 0 by default, a scan or usage error exits with 1, and findings with the gate enabled exit with 2.

## Trace a JWT algorithm to its caller

In JavaScript and TypeScript, the scanner binds ESM imports of `jsonwebtoken` and recognizes typed NestJS `JwtService` receivers. For signing and verification calls with inline options, it follows same-file scalar constants to the asymmetric algorithm literal. Both the call site and the value's origin appear in the report.

```ts
import { sign as issue } from 'jsonwebtoken';
const algorithm = 'PS256';
issue(payload, privateKey, { algorithm });
```

```text
tokens.ts:3 jsonwebtoken.sign PS256 ← algorithm:2 ← tokens.ts:2
```

JSON identifies the stronger evidence as `jwt-operation`. An inline literal may also produce an `algorithm-literal` inventory record. Counts describe evidence records. Runtime defaults, CommonJS imports, cross-file constants and options passed through variables are outside this trace.

## Detection coverage

| Languages | Examples of recognized source evidence |
| --- | --- |
| JavaScript, TypeScript | Node key-pair generation with literal algorithm arguments, JOSE and Web Crypto algorithm properties |
| Python | cryptography RSA, EC and Ed25519 key generation, PyCryptodome RSA generation |
| Go | crypto/rsa operations, ECDSA signatures, ECDH curve selection and Ed25519 calls |
| Java, Kotlin, Scala | JCA KeyPairGenerator.getInstance with a literal RSA or EC algorithm |
| C, C++ | OpenSSL RSA and EC key constructors, legacy key generation, EVP_PKEY_CTX_new_id with explicit RSA or EC |
| C# | .NET RSA.Create, ECDsa.Create and ECDiffieHellman.Create |
| Ruby | OpenSSL::PKey RSA and EC constructors and generation |
| PHP | OpenSSL public encryption and private decryption, Sodium Ed25519 signatures |
| Rust | rsa crate key generation and selected RustCrypto elliptic-curve secret key generation |
| Swift | CryptoKit P256/P384/P521 and Curve25519 signing and key-agreement private keys |

An **api-call** matches the spelling of a call in the syntax tree. An **algorithm-literal** records an algorithm in a JS/TS object property. A **dependency** records a supported direct package declaration in package.json, including its manifest section. Each finding gives the evidence available at that level. Production reachability, symbol ownership and parameter values supplied at runtime need separate verification.

This inventory covers the patterns in [calls.js](calls.js) and [scan.js](scan.js). Aliases, wrappers, calls with unusual formatting, additional cryptographic APIs, transitive dependencies and infrastructure-managed TLS can fall outside these rules. A clean scan means zero matching indicators in the files scanned. Source in tests and examples is included. The walker skips symlinks and common dependency, virtual environment and build directories.

## Development

```sh
npm ci --ignore-scripts
npm test
npm run coverage
```

Language fixtures exercise matching calls, ignored lookalikes and reported locations. CLI tests cover manifest evidence, directory traversal, JSON, text output, invalid input and exit codes. The CI matrix runs on Linux, macOS and Windows with Node 22 and 24.

To contribute a detection, add the smallest representative source example and a negative case in [languages.test.js](languages.test.js), implement the rule and run the coverage suite.

## License

[Apache License 2.0](LICENSE).
