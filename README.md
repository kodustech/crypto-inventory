# Crypto Inventory

Find public-key cryptography indicators in JavaScript and TypeScript repositories. Use the inventory to locate code worth reviewing during a post-quantum migration. The scanner reads local files without executing the target project or contacting a service.

## Run

Install Node.js 22 or newer. From this checkout:

```sh
npm ci
node cli.js /path/to/project
node cli.js /path/to/project --json
npm test
```

Installation requires access to the npm registry or a populated package cache. Subsequent scans run offline. Findings produce exit status 0. An input or scan error produces status 1.

## Reading a report

- **algorithm-literal** gives the file, line, property and algorithm found in a JS or TS object literal. The rules cover selected JOSE and Web Crypto identifiers in properties named `alg`, `algorithm`, `algorithms` and `name`. Follow the object to its caller to establish how it is used. Fixtures, examples and unrelated objects can also match.
- **dependency** records a direct declaration of jose, jsonwebtoken, elliptic, node-forge or node-rsa and its manifest section. These packages can support multiple algorithms.

Coverage is limited to these two rules. Dynamic settings, positional API arguments, transitive dependencies and infrastructure such as TLS termination fall outside this scan. An empty report establishes only that these rules found no indicators.

Source and tests are available under the [Apache License 2.0](LICENSE).
