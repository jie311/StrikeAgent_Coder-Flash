import type { NextConfig } from 'next';

const nextConfig: NextConfig = {
  devIndicators: false,
  allowedDevOrigins: ['127.0.0.1', 'localhost'],
  output: 'export',
  images: { unoptimized: true },
  trailingSlash: true,
  reactStrictMode: true,
  experimental: {
    middlewareClientMaxBodySize: '2gb',
  },
  async rewrites() {
    if (process.env.NODE_ENV === 'production') return [];
    return [
      { source: '/api/:path*', destination: 'http://127.0.0.1:8787/api/:path*' },
      { source: '/ws', destination: 'http://127.0.0.1:8787/ws' },
    ];
  },
};

export default nextConfig;
