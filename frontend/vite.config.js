import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// The built files in dist/ are committed: web.py serves them, so running the page needs no Node.
// base './' so the same build also works from a sub-folder, as on GitHub Pages
export default defineConfig({ base: './', plugins: [react()] })
