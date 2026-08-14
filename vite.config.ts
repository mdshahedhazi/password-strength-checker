import { defineConfig } from 'vite';
import { fileURLToPath, URL } from 'node:url';

// https://vitejs.dev/config/
export default defineConfig({
  // Relative base so the built site works correctly whether it's deployed
  // at the root of a GitHub Pages custom domain or under a project subpath
  // like username.github.io/repo-name/.
  base: '/password-strength-checker/',
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url)),
    },
  },
});
