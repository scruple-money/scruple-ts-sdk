import { defineConfig } from 'tsup';

export default defineConfig({
  entry: {
    index: 'src/index.ts',
    'crypto/index': 'src/crypto/index.ts',
    'onchain/index': 'src/onchain/index.ts',
    'ecash/index': 'src/ecash/index.ts',
    'providers/electrum': 'src/providers/electrum.ts',
    'providers/rpc': 'src/providers/rpc.ts',
    'storage/index': 'src/storage/index.ts',
  },
  format: ['esm', 'cjs'],
  dts: true,
  sourcemap: true,
  clean: true,
  splitting: true,
  treeshake: true,
  target: 'es2022',
  platform: 'neutral',
  external: ['node:fs', 'node:fs/promises', 'node:path', 'node:url', 'node:http', 'node:https', 'node:crypto', 'ws'],
  onSuccess: async () => {
    const fs = await import('node:fs');
    const path = await import('node:path');
    fs.mkdirSync(path.resolve('dist/wasm'), { recursive: true });
  },
});
