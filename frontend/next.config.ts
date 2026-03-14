import type { NextConfig } from "next";
import path from "node:path";

const backendUrl = process.env.NEXT_PUBLIC_BACKEND_URL || "http://localhost:4000";

const nextConfig: NextConfig = {
  outputFileTracingRoot: path.join(__dirname),
  devIndicators: false,
  async rewrites() {
    return [
      {
        source: "/auth/:path*",
        destination: `${backendUrl}/auth/:path*`
      },
      {
        source: "/health",
        destination: `${backendUrl}/health`
      }
    ];
  }
};

export default nextConfig;
