import { defineConfig, loadEnv, type ProxyOptions } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

function createSameOriginProxy(target: string): ProxyOptions {
  return {
    target,
    changeOrigin: true,
    bypass: (req) => {
      // Act as same-origin BFF dev reverse proxy: remove incoming browser Origin header
      // so `anvikshad` retains its strict fail-closed cross-origin CORS deny policy.
      delete req.headers.origin;
    },
  };
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, '.', '');
  const apiProxyTarget =
    env.VITE_API_PROXY_TARGET?.trim() || 'http://127.0.0.1:8080';

  return {
    plugins: [react(), tailwindcss()],
    server: {
      host: '127.0.0.1',
      port: 5173,
      proxy: {
        '/api': createSameOriginProxy(apiProxyTarget),
        '/health': createSameOriginProxy(apiProxyTarget),
      },
    },
  };
});
