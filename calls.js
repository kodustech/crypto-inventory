import { Language, Parser } from 'web-tree-sitter';
import { fileURLToPath } from 'node:url';

// The key selects an AST node type. Each expression is anchored at the call site
// and ends at its first argument or opening parenthesis.
const jca = [
  ['RSA', /^(?:java\.security\.)?KeyPairGenerator\s*\.\s*getInstance\s*\(\s*"RSA"\s*[,)]/i],
  ['EC', /^(?:java\.security\.)?KeyPairGenerator\s*\.\s*getInstance\s*\(\s*"EC"\s*[,)]/i]
];
const openssl = [
  ['RSA', /^(?:RSA_(?:new|generate_key_ex)\s*\(|EVP_PKEY_CTX_new_id\s*\(\s*EVP_PKEY_RSA\s*,)/],
  ['EC', /^(?:EC_KEY_(?:new|new_by_curve_name|generate_key)\s*\(|EVP_PKEY_CTX_new_id\s*\(\s*EVP_PKEY_EC\s*,)/]
];
const languages = [
  ['c', ['c', 'h'], 'call_expression', openssl],
  ['cpp', ['cc', 'cpp', 'cxx', 'hh', 'hpp', 'hxx'], 'call_expression', openssl],
  ['c_sharp', ['cs'], 'invocation_expression', [
    ['RSA', /^(?:System\.Security\.Cryptography\.)?RSA\.Create\s*\(/],
    ['EC', /^(?:System\.Security\.Cryptography\.)?(?:ECDsa|ECDiffieHellman)\.Create\s*\(/]
  ]],
  ['go', ['go'], 'call_expression', [
    ['RSA', /^rsa\.(?:GenerateKey|SignPSS|VerifyPSS|EncryptOAEP|DecryptOAEP)\s*\(/],
    ['EC', /^(?:ecdsa\.(?:GenerateKey|SignASN1|VerifyASN1)|ecdh\.(?:P256|P384|P521))\s*\(/],
    ['X25519', /^ecdh\.X25519\s*\(/],
    ['Ed25519', /^ed25519\.(?:GenerateKey|Sign|Verify)\s*\(/]
  ]],
  ['java', ['java'], 'method_invocation', jca],
  ['kotlin', ['kt', 'kts'], 'call_expression', jca],
  ['scala', ['scala', 'sc'], 'call_expression', jca],
  ['php', ['php'], 'function_call_expression', [
    ['RSA', /^\\?openssl_(?:public_encrypt|private_decrypt)\s*\(/i],
    ['Ed25519', /^\\?sodium_crypto_sign_(?:keypair|detached|verify_detached)\s*\(/i]
  ]],
  ['python', ['py', 'pyw'], 'call', [
    ['RSA', /^(?:rsa\.generate_private_key|RSA\.generate)\s*\(/],
    ['EC', /^ec\.generate_private_key\s*\(/],
    ['Ed25519', /^(?:ed25519\.)?Ed25519PrivateKey\.generate\s*\(/]
  ]],
  ['ruby', ['rb'], 'call', [
    ['RSA', /^(?:::)?OpenSSL::PKey::RSA\.(?:new|generate)\s*\(/],
    ['EC', /^(?:::)?OpenSSL::PKey::EC\.(?:new|generate)\s*\(/]
  ]],
  ['rust', ['rs'], 'call_expression', [
    ['RSA', /^(?:rsa::)?RsaPrivateKey::new\s*\(/],
    ['EC', /^(?:p256|p384|k256)::SecretKey::random\s*\(/]
  ]],
  ['swift', ['swift'], 'call_expression', [
    ['EC', /^(?:CryptoKit\.)?(?:P256|P384|P521)\.(?:Signing|KeyAgreement)\.PrivateKey\s*\(/],
    ['Ed25519', /^(?:CryptoKit\.)?Curve25519\.Signing\.PrivateKey\s*\(/],
    ['X25519', /^(?:CryptoKit\.)?Curve25519\.KeyAgreement\.PrivateKey\s*\(/]
  ]]
];
export const extensions = new Map(languages.flatMap(([language, suffixes, type, rules]) =>
  suffixes.map(extension => [extension, { language, type, rules }])
));

const grammars = new Map();
let initialized;
export async function inspectCalls(profile, code, file) {
  initialized ??= Parser.init();
  await initialized;
  if (!grammars.has(profile.language)) {
    const modulePath = profile.language === 'swift'
      ? '@lumis-sh/wasm-swift/tree-sitter-swift.wasm'
      : 'tree-sitter-wasms/out/tree-sitter-' + profile.language + '.wasm';
    const url = import.meta.resolve(modulePath);
    grammars.set(profile.language, Language.load(fileURLToPath(url)));
  }
  const parser = new Parser();
  let tree;
  try {
    parser.setLanguage(await grammars.get(profile.language));
    tree = parser.parse(code);
    const findings = [];
    const reportedStarts = new Set();
    for (const call of tree.rootNode.descendantsOfType(profile.type)) {
      // Nested calls such as ecdh.X25519().NewPrivateKey(k) share a start.
      if (reportedStarts.has(call.startIndex)) continue;
      // Restrict text reads to the short API prefix regardless of argument size.
      const prefix = code.slice(call.startIndex, Math.min(call.endIndex, call.startIndex + 256));
      for (const [name, pattern] of profile.rules) {
        const match = pattern.exec(prefix);
        if (!match) continue;
        reportedStarts.add(call.startIndex);
        findings.push({
          kind: 'api-call', file, line: call.startPosition.row + 1, name,
          api: match[0].split('(')[0].trim()
        });
      }
    }
    return findings;
  } finally {
    tree?.delete();
    parser.delete();
  }
}
