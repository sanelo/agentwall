import { defineConfig } from 'tsup';

export default defineConfig({
  entry: {
    'cli/index': 'src/cli/index.ts',
    index: 'src/index.ts',
  },
  format: ['esm'],
  target: 'node20',
  splitting: false,
  sourcemap: true,
  clean: true,
  dts: true,
  jsx: 'react-jsx',
  external: ['better-sqlite3', 'ink', 'react'],
  onSuccess: 'chmod +x dist/cli/index.js',
  banner: {
    js: '#!/usr/bin/env node',
  },
  esbuildOptions(options) {
    options.bundle = true;
  },
});
