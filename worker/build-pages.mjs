import { copyFileSync, mkdirSync } from 'node:fs';

/* wrangler 的 --outdir 产物是标准 ESM 包，Pages 的 advanced mode 只是要它叫 _worker.js */
mkdirSync('pages-dist', { recursive: true });
copyFileSync('dist/index.js', 'pages-dist/_worker.js');
console.log('pages-dist/_worker.js ready');
