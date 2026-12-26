import type { Plugin } from 'vite';
import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';

const DIST_FONT_WAIVER =
  '/* Hallmark · waive 1 · Inter and JetBrains Mono declared across tokens · Sluice operator workbench pairs Inter typography with JetBrains Mono telemetry */';

function preserveHallmarkCssHeader(): Plugin[] {
  let hallmarkHeader = '';
  return [
    {
      name: 'capture-hallmark-css-header',
      enforce: 'pre',
      transform(code, id) {
        const cleanId = id.split('?')[0].replace(/\\/g, '/');
        if (cleanId.endsWith('/styles/tokens.css')) {
          const headerLines = code
            .split(/\r?\n/)
            .filter((line) => /^\/\*\s*Hallmark\s*·/.test(line.trim()));
          if (headerLines.length > 0) {
            hallmarkHeader = `${[...headerLines, DIST_FONT_WAIVER].join('\n')}\n`;
          }
        }
        return null;
      },
    },
    {
      name: 'emit-hallmark-css-header',
      enforce: 'post',
      generateBundle(_options, bundle) {
        if (!hallmarkHeader) return;
        for (const asset of Object.values(bundle)) {
          if (
            asset.type === 'asset' &&
            asset.fileName.endsWith('.css') &&
            typeof asset.source === 'string' &&
            !asset.source.startsWith('/* Hallmark')
          ) {
            asset.source = `${hallmarkHeader}${asset.source}`;
          }
        }
      },
      transformIndexHtml(html) {
        return html.replace(
          /<link rel="stylesheet" crossorigin href="(\.\/assets\/[^"]+\.css)">/g,
          '<link rel="stylesheet" href="$1">',
        );
      },
    },
  ];
}

export default defineConfig({
  base: './',
  plugins: [react(), ...preserveHallmarkCssHeader()],
  build: {
    target: 'es2022',
    sourcemap: false,
  },
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: ['./src/testSetup.ts'],
    css: false,
  },
});
