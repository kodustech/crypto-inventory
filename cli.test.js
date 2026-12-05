import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import test from 'node:test';

const cli = fileURLToPath(new URL('./cli.js', import.meta.url));
function run(dir, ...args) {
  const result = spawnSync(process.execPath, [cli, ...args], { cwd: dir, encoding: 'utf8' });
  assert.ifError(result.error);
  return result;
}

test('CLI exit codes, file traversal and plain text output', t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'inventory-cli-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.mkdirSync(path.join(root, 'src'));
  fs.writeFileSync(path.join(root, 'src', 'key.py'), '# ø 🔑\nrsa.generate_private_key(65537,2048)');
  fs.writeFileSync(path.join(root, 'package.json'), '{"dependencies":{"jose":"*","other":"*"}}');
  fs.writeFileSync(path.join(root, 'readme.txt'), 'RSA_new();');
  const result = run(root, '--fail-on-findings');
  assert.equal(result.status, 2, result.stderr);
  assert.match(result.stdout, /src\/key.py:2 api-call rsa.generate_private_key RSA/);
  assert.match(result.stdout, /package.json dependency dependencies jose/);
  assert.match(result.stdout, /2 files scanned, 2 indicators/);
  assert.equal(run(root, 'src', '--json').status, 0);
  fs.writeFileSync(path.join(root, 'src', 'key.py'), '# empty');
  assert.equal(run(root, 'src', '--fail-on-findings').status, 0);
  assert.match(run(root, '--help').stdout, /Usage:/);
  assert.equal(run(root, 'src', 'src').status, 1);
  assert.equal(run(root, 'missing').status, 1);
  assert.equal(run(root, '--unknown').status, 1);
  fs.writeFileSync(path.join(root, 'package.json'), '{');
  const invalid = run(root, '--json');
  assert.equal(invalid.status, 1);
  assert.equal(invalid.stdout, '');
  assert.match(invalid.stderr, /package.json/);
});
