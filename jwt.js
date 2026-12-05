import ts from 'typescript';

const jwtAlgorithm = /^(?:RS(?:256|384|512)|PS(?:256|384|512)|ES(?:256K?|384|512)|EdDSA)$/;

// Bind local symbols without loading libraries, resolving external packages,
// reading tsconfig or executing project code.
function localChecker(source) {
  const options = { noLib: true, noResolve: true, allowJs: true, types: [] };
  const host = ts.createCompilerHost(options);
  host.getSourceFile = () => source;
  host.resolveModuleNames = names => Array(names.length).fill(undefined);
  return ts.createProgram([source.fileName], options, host).getTypeChecker();
}

function declaration(checker, id) {
  const symbol = ts.isShorthandPropertyAssignment(id.parent)
    ? checker.getShorthandAssignmentValueSymbol(id.parent)
    : checker.getSymbolAtLocation(id);
  return symbol?.declarations?.[0];
}

function imported(checker, id) {
  const decl = declaration(checker, id);
  if (!decl) return;
  if (ts.isImportSpecifier(decl)) {
    const key = (decl.propertyName ?? decl.name).text;
    return [decl.parent.parent.parent.moduleSpecifier.text, key === 'default' ? '*' : key];
  }
  if (ts.isNamespaceImport(decl)) return [decl.parent.parent.moduleSpecifier.text, '*'];
  if (ts.isImportClause(decl)) return [decl.parent.moduleSpecifier.text, '*'];
}

function operation(checker, call) {
  const callee = call.expression;
  if (ts.isIdentifier(callee)) {
    const binding = imported(checker, callee);
    if (binding?.[0] === 'jsonwebtoken' && ['sign', 'verify'].includes(binding[1])) {
      return { library: binding[0], method: binding[1], options: call.arguments[2] };
    }
  }
  if (!ts.isPropertyAccessExpression(callee)) return;
  const receiver = callee.expression;
  const method = callee.name.text;
  if (ts.isIdentifier(receiver) && ['sign', 'verify'].includes(method)) {
    const binding = imported(checker, receiver);
    if (binding?.[0] === 'jsonwebtoken' && binding[1] === '*') {
      return { library: binding[0], method, options: call.arguments[2] };
    }
  }
  if (!['sign', 'signAsync', 'verify', 'verifyAsync'].includes(method)) return;
  if (!ts.isPropertyAccessExpression(receiver) || receiver.expression.kind !== ts.SyntaxKind.ThisKeyword) return;
  const type = declaration(checker, receiver.name)?.type;
  if (!type || !ts.isTypeReferenceNode(type)) return;
  const binding = imported(checker, type.typeName);
  if (binding?.[0] === '@nestjs/jwt' && binding[1] === 'JwtService') {
    return { library: binding[0], method, options: call.arguments[1] };
  }
}

function line(source, node) {
  return source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1;
}

function unwrap(node) {
  while (node && (ts.isAsExpression(node) || ts.isParenthesizedExpression(node) ||
      ts.isSatisfiesExpression(node) || ts.isTypeAssertionExpression(node))) node = node.expression;
  return node;
}

function literalEvidence(source, checker, node) {
  const via = [];
  const seen = new Set();
  node = unwrap(node);
  while (ts.isIdentifier(node)) {
    const decl = declaration(checker, node);
    if (!decl || !ts.isVariableDeclaration(decl) || !(decl.parent.flags & ts.NodeFlags.Const) ||
        !decl.initializer || seen.has(decl)) return;
    seen.add(decl);
    via.push({ symbol: node.text, line: line(source, decl) });
    node = unwrap(decl.initializer);
  }
  if (ts.isStringLiteralLike(node) && jwtAlgorithm.test(node.text)) {
    return { name: node.text, definitionLine: line(source, node), via };
  }
}

export function jwtOperations(source, file) {
  const checker = localChecker(source);
  const findings = [];
  function visit(node) {
    if (ts.isCallExpression(node)) {
      const op = operation(checker, node);
      const options = unwrap(op?.options);
      if (options && ts.isObjectLiteralExpression(options)) {
        const key = op.method.startsWith('sign') ? 'algorithm' : 'algorithms';
        // Later spreads and computed keys can override an earlier value.
        for (const field of [...options.properties].reverse()) {
          if (ts.isSpreadAssignment(field) || ts.isComputedPropertyName(field.name)) break;
          if (field.name.text !== key) continue;
          if (!ts.isPropertyAssignment(field) && !ts.isShorthandPropertyAssignment(field)) break;
          const value = unwrap(ts.isPropertyAssignment(field) ? field.initializer : field.name);
          if (key === 'algorithms' && !ts.isArrayLiteralExpression(value)) break;
          const values = key === 'algorithms' ? value.elements : [value];
          for (const item of values) {
            const evidence = literalEvidence(source, checker, item);
            if (evidence) findings.push({
              kind: 'jwt-operation', file, line: line(source, node),
              api: op.library + '.' + op.method, ...evidence
            });
          }
          break;
        }
      }
    }
    ts.forEachChild(node, visit);
  }
  visit(source);
  return findings;
}
