import { build } from 'esbuild';
import fs from 'node:fs';
import path from 'node:path';
const base = {
  bundle: true,
  loader: { '.svg': 'dataurl' },
  target: 'es2022',
  minify: true,
  legalComments: 'eof',
  define: { 'process.env.NODE_ENV': '"production"' },
};
fs.mkdirSync('.work', { recursive: true });
const result = await build({
  ...base,
  entryPoints: ['src/main.tsx'],
  outfile: '.work/client.js',
  metafile: true,
  plugins: [
    {
      name: 'read-adapter',
      setup(b) {
        b.onLoad({ filter: /witness-read.mjs$/ }, (args) => ({
          contents: fs.readFileSync(args.path, 'utf8'),
          loader: 'text',
        }));
      },
    },
  ],
});
fs.copyFileSync('.work/client.js', 'client.js');

// Mirror clean static bundle into ../app/public containing ONLY index.html, client.js, styles.css, mark.svg, and fonts/
const staticOut = path.resolve('..', 'app', 'public');
fs.rmSync(staticOut, { recursive: true, force: true });
fs.mkdirSync(staticOut, { recursive: true });
for (const file of ['index.html', 'client.js', 'styles.css', 'mark.svg']) {
  fs.copyFileSync(file, path.join(staticOut, file));
}
fs.cpSync('fonts', path.join(staticOut, 'fonts'), { recursive: true });

const names = new Set(
  [...Object.keys(result.metafile.inputs)]
    .filter((s) => s.startsWith('node_modules/'))
    .map((s) => s.match(/^node_modules\/(?:@[^/]+\/)?[^/]+/)[0]),
);
let notices = '';
for (const name of Array.from(names).sort()) {
  const file = fs.readdirSync(name).find((f) => /^licen[sc]e(\.md|\.txt)?$/i.test(f));
  if (file) notices += name.slice(13) + '\n' + fs.readFileSync(name + '/' + file, 'utf8') + '\n\n';
}
fs.writeFileSync('THIRD_PARTY.txt', notices);
