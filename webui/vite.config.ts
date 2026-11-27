import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

// The UI is built with `npm run build` and served by the Python backend (python -m src.web).
export default defineConfig({
  plugins: [react(), tailwindcss()],
})
