import fs from 'node:fs';
import path from 'node:path';
import ts from 'typescript';
import { jwtOperations } from './jwt.js';
import { extensions, inspectCalls } from './calls.js';

const excluded = new Set(['.git', 'node_modules', 'dist', 'build', 'coverage', '.next', '.venv', 'venv', 'vendor', 'target', '.gradle', '.build', '__pycache__']);
const packages = new Set(['jose', 'jsonwebtoken', 'elliptic', 'node-forge', 'node-rsa']);
const algorithms = /^(?:(?:RS|PS|ES)(?:256|384|512)|ES256K|EdDSA|Ed25519|Ed448|X25519|X448|RSA-(?:OAEP(?:-(?:256|384|512))?|PSS)|RSASSA-PKCS1-v1_5|ECDSA|ECDH)$/i;

export async function scan(root) {
  const findings = [];
  let filesScanned = 0;

  async function visitDirectory(directory) {
    for (const entry of fs.readdirSync(directory, { withFileTypes: true }).sort((a,b) => a.name.localeCompare(b.name, 'en'))) {
      const full = path.join(directory, entry.name);
      const file = path.relative(root, full).split(path.sep).join('/');
      if (entry.isDirectory() && !excluded.has(entry.name)) await visitDirectory(full);
      if (!entry.isFile()) continue;
      const profile = extensions.get(path.extname(entry.name).slice(1).toLowerCase());
      if (profile) {
        filesScanned++;
        const matches = await inspectCalls(profile, fs.readFileSync(full, 'utf8'), file);
        for (const match of matches) findings.push(match);
      } else if (entry.name === 'package.json') {
        filesScanned++;
        let manifest;
        try {
          manifest = JSON.parse(fs.readFileSync(full, 'utf8'));
        } catch (error) {
          throw new Error(file + ': could not read a JSON manifest', { cause: error });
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
          if (ts.isCallExpression(node)) {
            const callee = node.expression;
            const method = ts.isPropertyAccessExpression(callee) ? callee.name.text : callee.text;
            const type = node.arguments[0];
            if (['generateKeyPair', 'generateKeyPairSync'].includes(method) && type &&
                ts.isStringLiteralLike(type) && /^(rsa|rsa-pss|ec|ed25519|ed448|x25519|x448)$/.test(type.text)) {
              const { line } = source.getLineAndCharacterOfPosition(node.getStart(source));
              findings.push({ kind: 'api-call', file, line: line + 1, api: method, name: type.text });
            }
          }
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
        if (source.statements.some(stmt => ts.isImportDeclaration(stmt) &&
            ['jsonwebtoken', '@nestjs/jwt'].includes(stmt.moduleSpecifier.text))) {
          for (const finding of jwtOperations(source, file)) findings.push(finding);
        }
      }
    }
  }
  await visitDirectory(root);
  return { filesScanned, findings };
}
