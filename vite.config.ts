/// <reference types="vitest/config" />
import { defineConfig } from 'vite';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  base: '/crypto-lab-hash-zoo/',
  plugins: [
    pyodideAssets(),
    pythonKit({
      directory: 'python',
      fileName: 'hash-zoo-python-kit.zip',
      prefix: 'hash-zoo-python-kit',
    }),
  ],
  worker: { format: 'es' },
  build: { target: 'es2022', sourcemap: true },
  test: {
    // Unit tests live next to the source under src/. The Playwright a11y suite
    // in e2e/ is driven by `npm run test:a11y`, not vitest, so exclude it here.
    include: ['src/**/*.{test,spec}.ts'],
    exclude: ['e2e/**', 'node_modules/**', 'dist/**'],
    environment: 'node',
  },
});
