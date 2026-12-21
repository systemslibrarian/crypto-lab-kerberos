import { defineConfig } from 'vitest/config';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';

export default defineConfig({
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'kerberos-python-kit.zip', prefix: 'kerberos-python-kit' }),
  ],
  base: '/crypto-lab-kerberos/',
  build: { target: 'es2022' },
  test: {
    // Only run Vitest unit tests. The Playwright e2e specs (e2e/) must not be
    // collected by Vitest, or they throw "test() was not expected here".
    include: ['test/**/*.test.ts'],
  },
});
