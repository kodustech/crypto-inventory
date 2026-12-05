import fs from 'node:fs';
import path from 'node:path';
import ts from 'typescript';

const excluded = new Set(['.git', 'node_modules', 'dist', 'build', 'coverage', '.next']);
const packages = new Set(['jose', 'jsonwebtoken', 'elliptic', 'node-forge', 'node-rsa']);
const algorithms = /^(?:(?:RS|PS|ES)(?:256|384|512)|ES256K|EdDSA|Ed25519|Ed448|X25519|X448|RSA-(?:OAEP(?:-(?:256|384|512))?|PSS)|RSASSA-PKCS1-v1_5|ECDSA|ECDH)$/i;

export function scan(root) {
  const findings = [];
  let filesScanned = 0;

  function visitDirectory(directory) {
    for (const entry of fs.readdirSync(directory, { withFileTypes: true }).sort((a,b) => a.name.localeCompare(b.name, 'en'))) {
      const full = path.join(directory, entry.name);
      const file = path.relative(root, full).split(path.sep).join('/');
      if (entry.isDirectory() && !excluded.has(entry.name)) visitDirectory(full);
      if (!entry.isFile()) continue;
      if (entry.name === 'package.json') {
        filesScanned++;
        let manifest;
        try {
          manifest = JSON.parse(fs.readFileSync(full, 'utf8'));
        } catch (error) {
          throw new Error(file + ': ' + error.message);
        }
        for (const section of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies']) {
          for (const name of Object.keys(manifest[section] ?? {})) {
            if (packages.has(name)) findings.push({ kind: 'dependency', file, section, name });
          }
        }
      } else if (/\.(?:[cm]?[jt]s|[jt]sx)$/.test(entry.name)) {
        filesScanned++;
        const source = ts.createSourceFile(full, fs.readFileSync(full, 'utf8'), ts.ScriptTarget.Latest);
        function visit(node) {
          if (ts.isPropertyAssignment(node)) {
            const property = node.name.text;
            const values = property === 'algorithms' && ts.isArrayLiteralExpression(node.initializer)
              ? node.initializer.elements : [node.initializer];
            if (['algorithm', 'algorithms', 'alg', 'name'].includes(property)) {
              for (const value of values) {
                if (!ts.isStringLiteralLike(value) || !algorithms.test(value.text)) continue;
                const { line } = source.getLineAndCharacterOfPosition(value.getStart(source));
                findings.push({ kind: 'algorithm-literal', file, line: line + 1, property, name: value.text });
              }
            }
          }
          ts.forEachChild(node, visit);
        }
        visit(source);
      }
    }
  }
  visitDirectory(root);
  return { filesScanned, findings };
}
