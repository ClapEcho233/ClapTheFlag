import { realpathSync } from 'node:fs';
import { copyFile, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import ts from 'typescript';

// Copy only the plugin's own import graph, keeping the dist/src layout so relative imports
// such as evidence/capture.js -> ../records.js still resolve inside the Mode bundle.
export const ALLOWED_EXTERNAL = new Set([
  'node:crypto',
  'node:net',
  'node:path',
  'node:stream/consumers',
  '@saturn-universe/plugin-sdk',
]);
const FORBIDDEN_LOCAL = [
  /(^|\/)evidence\/(store|review|ledger|traces|views)\.js$/,
  /(^|\/)offline\//,
  /(^|\/)(evaluation|judging|report|host|identity|material|receipt|deadlines)\.js$/,
];
const FORBIDDEN_LOADERS = new Set(['require', 'createRequire']);

const toPosix = p => p.replaceAll('\\', '/');
const isOutside = (rawRel, posixRel) =>
  !posixRel || isAbsolute(rawRel) || isAbsolute(posixRel) || posixRel === '..' || posixRel.startsWith('../');
const isRelativeSpec = spec =>
  spec === '.' || spec === '..' || spec.startsWith('./') || spec.startsWith('../') ||
  spec.startsWith('.\\') || spec.startsWith('..\\');

// Parse emitted JS with the TypeScript AST so quotes, re-exports, query strings, comments,
// dynamic imports and CommonJS loaders cannot bypass or false-positive the boundary check.
export function extractSpecifiers(label, code) {
  const sf = ts.createSourceFile(label, code, ts.ScriptTarget.Latest, true, ts.ScriptKind.JS);
  const specs = [];
  const visit = node => {
    if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) {
      if (node.moduleSpecifier) {
        if (!ts.isStringLiteral(node.moduleSpecifier)) {
          throw new Error(`Non-literal module specifier is forbidden (in ${label})`);
        }
        specs.push(node.moduleSpecifier.text);
      }
    } else if (ts.isImportEqualsDeclaration(node)) {
      throw new Error(`CommonJS import= is forbidden (in ${label})`);
    } else if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
      const [arg] = node.arguments;
      if (!arg || !ts.isStringLiteralLike(arg)) {
        throw new Error(`Dynamic non-literal import() is forbidden (in ${label})`);
      }
      specs.push(arg.text);
    } else if (ts.isPropertyAccessExpression(node) && FORBIDDEN_LOADERS.has(node.name.text)) {
      throw new Error(`${node.name.text} is forbidden (in ${label})`);
    } else if (ts.isElementAccessExpression(node) &&
      ts.isStringLiteralLike(node.argumentExpression) &&
      FORBIDDEN_LOADERS.has(node.argumentExpression.text)) {
      throw new Error(`${node.argumentExpression.text} is forbidden (in ${label})`);
    } else if (ts.isIdentifier(node) && FORBIDDEN_LOADERS.has(node.text)) {
      const parent = node.parent;
      const asKey = (ts.isPropertyAssignment(parent) && parent.name === node) ||
        (ts.isMethodDeclaration(parent) && parent.name === node);
      if (!asKey) throw new Error(`${node.text} is forbidden (in ${label})`);
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return specs;
}

export async function scanPluginGraph(sourceDir, entry = 'plugin.js') {
  const root = resolve(sourceDir);
  const pending = [resolve(root, entry)];
  const seen = new Set();
  const files = [];
  while (pending.length) {
    const file = pending.pop();
    if (seen.has(file)) continue;
    seen.add(file);
    const rawRel = relative(root, file);
    const rel = toPosix(rawRel);
    if (isOutside(rawRel, rel)) throw new Error('Plugin import escapes source root: ' + rel);
    const code = await readFile(file, 'utf8');
    for (const spec of extractSpecifiers(rel, code)) {
      if (isRelativeSpec(spec)) {
        const targetFile = fileURLToPath(new URL(spec, pathToFileURL(file)));
        const rawTarget = relative(root, targetFile);
        const target = toPosix(rawTarget);
        if (isOutside(rawTarget, target)) {
          throw new Error(`Plugin import escapes source root: ${target} (from ${rel})`);
        }
        if (FORBIDDEN_LOCAL.some(rule => rule.test(target))) {
          throw new Error(`Mode bundle must not include ${target} (from ${rel})`);
        }
        pending.push(targetFile);
      } else if (!ALLOWED_EXTERNAL.has(spec)) {
        throw new Error(`Mode bundle must not import ${spec} (from ${rel})`);
      }
    }
    files.push({ file, rel });
  }
  return files;
}

export async function bundlePlugin(
  sourceDir = resolve('dist/src'),
  bundleDir = resolve('dist/claptheflag'),
  manifest = resolve('mode.toml'),
) {
  const files = await scanPluginGraph(sourceDir, 'plugin.js');
  await rm(bundleDir, { recursive: true, force: true });
  await mkdir(bundleDir, { recursive: true });
  await copyFile(manifest, join(bundleDir, 'mode.toml'));
  await writeFile(join(bundleDir, 'package.json'), '{"type":"module"}\n');
  for (const { file, rel } of files) {
    await mkdir(dirname(join(bundleDir, rel)), { recursive: true });
    await copyFile(file, join(bundleDir, rel));
  }
  return files.map(f => f.rel).sort();
}

const isMain = Boolean(process.argv[1]) &&
  realpathSync(resolve(process.argv[1])) === realpathSync(fileURLToPath(import.meta.url));
if (isMain) {
  await bundlePlugin();
}
