/** @type {import('next').NextConfig} */

// Where the backend actually listens. Server-side only — the browser never sees
// this value, it only ever talks to the Next.js origin.
const BACKEND_ORIGIN = process.env.BACKEND_ORIGIN || "http://127.0.0.1:8000";

const nextConfig = {
  reactStrictMode: true,
  eslint: { ignoreDuringBuilds: true },

  // NOTE: no `env: { NEXT_PUBLIC_API_URL: ... }` block here on purpose. Giving
  // it a default would force an absolute cross-origin base even when the app is
  // meant to talk to its own origin, which is the bug this config fixes.

  /**
   * Proxy the API through this origin.
   *
   * Without this the browser calls the backend on its own port. That is
   * cross-origin, so the browser first sends a CORS preflight — and preflights
   * carry no cookies. Behind the instance's token-auth edge that unauthenticated
   * OPTIONS is answered with 401, the real request is never sent, and the user
   * sees only "Cannot reach the API server".
   *
   * Routing through Next keeps every browser request same-origin: one origin,
   * one auth cookie, no preflight, and the backend stays on loopback where it is
   * not directly reachable from outside.
   */
  async rewrites() {
    return [{ source: "/api/:path*", destination: `${BACKEND_ORIGIN}/api/:path*` }];
  },
};

export default nextConfig;
