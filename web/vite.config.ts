import { defineConfig } from 'vitest/config';
import react from '@vitejs/plugin-react';
export default defineConfig({
  plugins: [react()],
  server: { proxy: { '/api': 'http://127.0.0.1:8080', '/openapi.json': 'http://127.0.0.1:8080', '/usage.md': 'http://127.0.0.1:8080' } },
  test: { include: ['src/**/*.test.ts'], pool: 'forks', maxWorkers: 2, minWorkers: 1 },
  build: { sourcemap: true, chunkSizeWarningLimit: 500 },
});
