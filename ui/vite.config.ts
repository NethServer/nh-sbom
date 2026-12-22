import { readFileSync } from 'node:fs'
import { fileURLToPath, URL } from 'node:url'
import tailwindcss from '@tailwindcss/vite'
import vue from '@vitejs/plugin-vue'
import type { Plugin } from 'vite'
import { defineConfig } from 'vitest/config'

const DATA_PATH = 'data/cves.json'
const dataFile = fileURLToPath(new URL(`../${DATA_PATH}`, import.meta.url))

/** Serves and publishes data/cves.json of the repository next to the page. */
function vulnerabilityData(): Plugin {
  return {
    name: 'vulnerability-data',
    configureServer(server) {
      server.middlewares.use(`/${DATA_PATH}`, (_request, response) => {
        response.setHeader('Content-Type', 'application/json')
        response.end(readFileSync(dataFile))
      })
    },
    generateBundle() {
      const source = readFileSync(dataFile, 'utf-8')
      JSON.parse(source) // a broken file stops the build
      this.emitFile({ type: 'asset', fileName: DATA_PATH, source })
    },
  }
}

export default defineConfig({
  // Relative addresses: the site works under any path, whatever the name of the repository
  base: './',
  plugins: [vue(), tailwindcss(), vulnerabilityData()],
  resolve: { alias: { '@': fileURLToPath(new URL('./src', import.meta.url)) } },
  // The sheets are outside this folder
  server: { fs: { allow: ['..'] } },
  build: { chunkSizeWarningLimit: 1500 },
  test: { environment: 'jsdom', restoreMocks: true },
})
