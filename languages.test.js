import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { scan } from './scan.js';

// Each source includes a real expression, an inert lookalike in a string or
// comment, and a call to a related API outside the rule's scope.
const fixtures = [
  ['c', 'void f(){ RSA_new(); EC_KEY_new(); RSA_new_extra(); /* RSA_new(); */ }', ['RSA', 'EC']],
  ['cpp', 'void f(){ EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, 0); EVP_PKEY_CTX_new_id(EVP_PKEY_EC, 0); EVP_PKEY_CTX_new_id(EVP_PKEY_AES, 0); /* RSA_new(); */ }', ['RSA', 'EC']],
  ['cs', 'class A { void F(){ RSA.Create(); ECDsa.Create(); Aes.Create(); /* RSA.Create(); */ } }', ['RSA', 'EC']],
  ['go', 'package main\nfunc f(){ rsa.GenerateKey(r, 2048); ed25519.GenerateKey(r); ecdh.P256(); ecdh.X25519().NewPrivateKey(k); aes.NewCipher(k) /* rsa.GenerateKey(r, 2048) */ }', ['RSA', 'Ed25519', 'EC', 'X25519']],
  ['java', 'class A {void f(){KeyPairGenerator.getInstance("RSA"); KeyPairGenerator.getInstance("EC"); Cipher.getInstance("RSA"); /* KeyPairGenerator.getInstance("EC"); */ }}', ['RSA', 'EC']],
  ['kt', 'fun f() { KeyPairGenerator.getInstance("RSA"); KeyPairGenerator.getInstance("EC"); KeyGenerator.getInstance("AES") /* KeyPairGenerator.getInstance("EC") */ }', ['RSA', 'EC']],
  ['scala', 'object A { val r = KeyPairGenerator.getInstance("RSA"); val e = KeyPairGenerator.getInstance("EC"); val s = "KeyPairGenerator.getInstance" }', ['RSA', 'EC']],
  ['php', '<?php sodium_crypto_sign_keypair(); openssl_public_encrypt($a,$b,$c); openssl_encrypt($a,$b,$c); /* sodium_crypto_sign_keypair(); */', ['Ed25519', 'RSA']],
  ['py', 'rsa.generate_private_key(\n public_exponent=65537, key_size=2048)\nec.generate_private_key(curve)\nEd25519PrivateKey.generate()\nprint("rsa.generate_private_key()")\naes.generate()', ['RSA', 'EC', 'Ed25519']],
  ['rb', 'OpenSSL::PKey::RSA.new(2048)\nOpenSSL::PKey::EC.generate("prime256v1")\nputs "OpenSSL::PKey::RSA.new(2048)"\nOpenSSL::Cipher.new("aes-256-gcm")', ['RSA', 'EC']],
  ['rs', 'fn f(){ let r = RsaPrivateKey::new(rng, 2048); let e = p256::SecretKey::random(rng); let s = "RsaPrivateKey::new()"; foo::SecretKey::random(rng); }', ['RSA', 'EC']],
  ['swift', 'let e = P256.Signing.PrivateKey()\nlet s = Curve25519.Signing.PrivateKey()\nlet x = Curve25519.KeyAgreement.PrivateKey()\nlet fake = "P256.Signing.PrivateKey()"\nlet h = SHA256()', ['EC', 'Ed25519', 'X25519']],
  ['js', 'crypto.generateKeyPairSync("rsa", {}); generateKeyPair("ec", cb); /* generateKeyPair("ec", cb) */ generateKeyPair("aes", cb);', ['rsa', 'ec']],
  ['ts', 'const x = { algorithm: "RS256", name: "AES-GCM" }; generateKeyPairSync("ed25519"); // {algorithm: "ES256"}', ['RS256', 'ed25519']]
];

for (const [ext, code, names] of fixtures) {
  test('source evidence for .' + ext, async t => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'inventory-'));
    t.after(() => fs.rmSync(root, { recursive: true, force: true }));
    const file = 'fixture.' + ext;
    fs.writeFileSync(path.join(root, file), '\n' + code);
    const report = await scan(root);
    assert.equal(report.filesScanned, 1);
    assert.deepEqual(report.findings.map(item => item.name), names);
    for (const finding of report.findings) {
      assert.equal(finding.file, file);
      assert.ok(code.split('\n')[finding.line - 2].includes(finding.api ?? finding.property));
    }
  });
}
