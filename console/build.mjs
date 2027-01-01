// Builds the console: types of the API from docs/openapi.json, and one script and one style sheet that
// the server embeds. The result is committed, so that building Wardreeve needs no Node.
import { copyFile, readFile, writeFile } from 'node:fs/promises';
import { build, context } from 'esbuild';

const doc = JSON.parse(await readFile(new URL('../docs/openapi.json', import.meta.url), 'utf8'));
const type = s => {
  if (!s || !Object.keys(s).length) return 'unknown';
  if (s.$ref) return s.$ref.split('/').pop();
  if (s.enum) return s.enum.map(x => JSON.stringify(x)).join(' | ');
  const any = s.anyOf ?? s.oneOf;
  if (any) return any.map(type).join(' | ');
  if (Array.isArray(s.type)) return s.type.map(t => type({ ...s, type: t })).join(' | ');
  switch (s.type) {
    case 'string': case 'boolean': case 'null': return s.type;
    case 'integer': case 'number': return 'number';
    case 'array': return `(${type(s.items)})[]`;
    case 'object':
      if (s.properties) return '{ ' + Object.entries(s.properties).map(([k, v]) => `${JSON.stringify(k)}${s.required?.includes(k) ? '' : '?'}: ${type(v)}`).join('; ') + ' }';
      return `Record<string, ${s.additionalProperties && s.additionalProperties !== true ? type(s.additionalProperties) : 'any'}>`;
  }
  return 'unknown';
};
await writeFile(new URL('src/schema.ts', import.meta.url), '// Made by build.mjs from docs/openapi.json. Do not edit.\n'
  + Object.entries(doc.components.schemas).map(([k, v]) => `export type ${k} = ${type(v)};\n`).join(''));

// What the developers' pages show: the very programs that cmd/wardreeve/sdk_test.go runs.
const text = path => readFile(new URL('../' + path, import.meta.url), 'utf8').then(s => s.replaceAll('\r', ''));
const version = JSON.parse(await text('sdk/typescript/package.json')).version;
const quickstart = { go: await text('client/example/quickstart/main.go'), typescript: await text('sdk/typescript/example/quickstart.ts'), python: await text('sdk/python/example/quickstart.py'), java: await text('sdk/java/example/Quickstart.java'),
  csharp: (await text('sdk/dotnet/example/quickstart.cs')).replace('#:project ../src/Wardreeve.Client\n', `#:package Wardreeve.Client@${version}\n`),
  php: (await text('sdk/php/example/quickstart.php')).replace("'/../vendor/", "'/vendor/") };
const define = { 'process.env.NODE_ENV': '"production"', QUICKSTART: JSON.stringify(quickstart), VERSION: JSON.stringify(version) };

// The licenses of the libraries inside, for scripts/licenses.sh.
let licenses = '';
for (const name of ['react', 'react-dom', 'scheduler', '@fontsource-variable/hanken-grotesk', '@fontsource-variable/jetbrains-mono']) {
  const dir = new URL('node_modules/' + name + '/', import.meta.url);
  licenses += `\n======== ${name} ${JSON.parse(await readFile(new URL('package.json', dir), 'utf8')).version} (console): LICENSE\n\n${(await readFile(new URL('LICENSE', dir), 'utf8')).replaceAll('\r', '')}`;
}
await writeFile(new URL('../internal/web/licenses.txt', import.meta.url), licenses);

// The typefaces, served by Wardreeve itself: no other server learns who opens a page. app.css names them.
for (const [family, set, name] of [['hanken-grotesk', 'latin', 'sans'], ['hanken-grotesk', 'latin-ext', 'sans-ext'], ['jetbrains-mono', 'latin', 'mono']])
  await copyFile(new URL(`node_modules/@fontsource-variable/${family}/files/${family}-${set}-wght-normal.woff2`, import.meta.url), new URL(`../internal/web/static/${name}.woff2`, import.meta.url));

const options = {
  absWorkingDir: import.meta.dirname, entryPoints: { console: 'src/main.tsx', account: 'src/hosted.tsx' }, outdir: '../internal/web/static', bundle: true, minify: true, format: 'esm',
  target: ['es2024', 'chrome124', 'firefox125', 'safari17.5'], jsx: 'automatic', define, legalComments: 'eof', charset: 'utf8', logLevel: 'info', metafile: true,
};
if (process.argv.includes('--watch')) await (await context(options)).watch();
else {
  const { metafile } = await build(options);
  const found = new Set(Object.keys(metafile.inputs).map(f => /node_modules\/([^/]+)/.exec(f)?.[1]).filter(Boolean));
  for (const name of found) if (!licenses.includes('======== ' + name + ' ')) throw new Error('the license of ' + name + ' is not included');
}
