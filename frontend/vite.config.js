import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// The built files in dist/ are committed: web.py serves them, so running the page needs no Node.
export default defineConfig({ plugins: [react()] })
