import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  build: {
    rollupOptions: {
      output: {
        manualChunks: {
          'react-runtime': ['react', 'react-dom', 'react-router-dom'],
          charting: ['recharts'],
          'realtime-data': ['axios', 'socket.io-client'],
          icons: ['lucide-react'],
        },
      },
    },
  },
  server: {
    port: 5173,
    // Proxy API requests to the backend during development
    // This eliminates CORS issues entirely
    proxy: {
      '/api': {
        target: 'http://localhost:3000',
        changeOrigin: true,
        secure: false,
      },
    },
  },
})
