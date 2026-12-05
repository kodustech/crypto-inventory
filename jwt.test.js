import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { scan } from './scan.js';

test('trace JWT operations to their package, option and scalar definitions', async t => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'jwt-inventory-'));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  const code = [
    "import * as jwt from 'jsonwebtoken';",
    "import { sign as issue, verify } from 'jsonwebtoken';",
    "import { JwtService as Service } from '@nestjs/jwt';",
    "const DEFAULT = 'PS256' as const;",
    "const algorithm = (DEFAULT);",
    "issue(payload, key, { algorithm });",
    "verify(token, key, { algorithms: [DEFAULT, 'ES256', 'HS256'] });",
    "class Auth { constructor(private jwt: Service) {}",
    "  token() { return this.jwt.signAsync(payload, { algorithm: 'RS256' } as any); } }",
    "jwt.sign(payload, key, { ...unknown, algorithm: <string>'EdDSA' });",
    "let mutable = 'RS256';",
    "jwt.sign(payload, key, { algorithm: mutable });",
    "jwt.sign(payload, key, { algorithm, ...other });",
    "jwt.sign(payload, key, { algorithm, [dynamic]: x });",
    "jwt.sign(payload, key, { algorithm, get algorithm() {return 'RS256';} });",
    "function f(jwt) { jwt.sign(payload, key, {algorithm}); }",
    "const a = b, b = a; issue(p,k,{algorithm:a});",
    "other.sign(p,k,{algorithm});",
    "issue(p,k,{algorithm:process.env.ALG});",
    "jwt.sign(p,k,{algorithm:'RS256', algorithm:'HS256'});",
    "class Unrelated { jwt: Other; issue(){ this.jwt.sign(p,{algorithm}); } }",
    "jwt.verify(token,key);",
    "unknown(); (true ? verify : issue)(p,k,{algorithm});",
    "import { decode } from 'jsonwebtoken'; decode(token);",
    "class Untyped { jwt; issue(){ this.jwt.sign(p,{algorithm}); } }",
    "issue(p,k,{expiresIn:'5m'});",
    "issue(p,k,{algorithm:'ES384'} satisfies Options);",
    "import jwtDefault from 'jsonwebtoken'; jwtDefault.verify(p,k,{algorithms:['PS384']});",
    "import {default as jwtAlias} from 'jsonwebtoken'; jwtAlias.sign(p,k,{algorithm:'PS512'});",
    "jwtDefault.decode(p); jwt.verify(p,k,{algorithms:'PS256'});"
  ].join('\n');
  fs.writeFileSync(path.join(root, 'app.ts'), code);
  const { findings } = await scan(root);
  const operations = findings.filter(item => item.kind === 'jwt-operation');
  assert.deepEqual(operations.map(({ api, line, name, definitionLine }) => [api,line,name,definitionLine]), [
    ['jsonwebtoken.sign',6,'PS256',4], ['jsonwebtoken.verify',7,'PS256',4],
    ['jsonwebtoken.verify',7,'ES256',7], ['@nestjs/jwt.signAsync',9,'RS256',9],
    ['jsonwebtoken.sign',10,'EdDSA',10], ['jsonwebtoken.sign',27,'ES384',27],
    ['jsonwebtoken.verify',28,'PS384',28], ['jsonwebtoken.sign',29,'PS512',29]
  ]);
  assert.deepEqual(operations[0].via, [{symbol:'algorithm',line:5},{symbol:'DEFAULT',line:4}]);
  const cli = fileURLToPath(new URL('./cli.js', import.meta.url));
  assert.match(execFileSync(process.execPath, [cli, root], {encoding:'utf8'}),
    /app.ts:6 jsonwebtoken.sign PS256 ← algorithm:5 ← DEFAULT:4 ← app.ts:4/);
});
