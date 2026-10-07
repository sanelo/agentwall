import { defineConfig } from 'tsup';

export default defineConfig({
  entry: {
    'cli/index': 'src/cli/index.ts',
    index: 'src/index.ts',
  },
  format: ['esm'],
  target: 'node22',
  splitting: false,
  sourcemap: true,
  clean: true,
  dts: true,
  jsx: 'react-jsx',
  external: ['better-sqlite3', 'ink', 'react', '@modelcontextprotocol/sdk', 'smol-toml', 'jsonc-parser'],
  onSuccess: 'chmod +x dist/cli/index.js',
  esbuildOptions(options) {
    options.bundle = true;
  },
});
