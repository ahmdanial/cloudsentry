import process from 'node:process'
import { defineConfig, searchForWorkspaceRoot } from 'vite'
import react from '@vitejs/plugin-react'

// https://vite.dev/config/
// The CloudSentry API listens on 127.0.0.1:8000 only. Proxying /api through the
// Vite server keeps the browser on a single origin, so no AWS credentials or API
// keys ever live in the frontend: the backend resolves credentials from the
// local AWS profile. CLOUDSENTRY_API points a test frontend at a test backend.
const target = process.env.CLOUDSENTRY_API || 'http://127.0.0.1:8000'
const api = { '/api': { target, changeOrigin: false } }

// Preload the self-hosted fonts (hashed at build time) so the swap from the
// fallback font does not shift the layout. No extra dependency.
const preloadFonts = {
  name: 'cloudsentry-preload-fonts',
  apply: 'build',
  transformIndexHtml: {
    order: 'post',
    handler: (_html, ctx) => Object.keys(ctx.bundle || {})
      .filter(file => file.endsWith('.woff2'))
      .map(file => ({ tag: 'link', injectTo: 'head', attrs: { rel: 'preload', as: 'font', type: 'font/woff2', href: `/${file}`, crossorigin: '' } })),
  },
}

export default defineConfig({
  plugins: [react(), preloadFonts],
  // Shared design tokens and fonts live in ../branding (also used by the demo page).
  server: {
    host: '127.0.0.1', port: 5173, proxy: api,
    fs: { allow: [searchForWorkspaceRoot(process.cwd()), '../branding'] },
  },
  preview: { host: '127.0.0.1', port: 5173, proxy: api },
})
