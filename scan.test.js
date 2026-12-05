import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { execFileSync } from 'node:child_process';

test('CLI reports manifest and literal evidence separately', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'crypto-inventory-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ dependencies: { jose: '*' } }));
  fs.writeFileSync(path.join(dir, 'app.ts'), [
    '// { alg: "ES512" }',
    'const options = { algorithms: ["RS256", "HS256"] };',
    'const other = { alg: "ES256" };'
  ].join('\n'));
  fs.mkdirSync(path.join(dir, 'node_modules'));
  fs.writeFileSync(path.join(dir, 'node_modules', 'unused.js'), 'const x = { alg: "ES512" };');
  const output = execFileSync(process.execPath, ['cli.js', dir, '--json']);
  assert.deepEqual(JSON.parse(output), { filesScanned: 2, findings: [
    { kind: 'algorithm-literal', file: 'app.ts', line: 2, property: 'algorithms', name: 'RS256' },
    { kind: 'algorithm-literal', file: 'app.ts', line: 3, property: 'alg', name: 'ES256' },
    { kind: 'dependency', file: 'package.json', section: 'dependencies', name: 'jose' }
  ] });
});
