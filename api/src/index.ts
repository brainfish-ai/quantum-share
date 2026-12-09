/**
 * Quantum Share API Server
 * Post-quantum secure secret sharing
 */

import { serve } from '@hono/node-server';
import { app } from './routes.js';
import { redis } from './redis.js';
import { config } from './config.js';

// Connect to Redis
await redis.connect();

// Start server
const server = serve({
  fetch: app.fetch,
  port: config.port,
});

console.log(`
🔐 Quantum Share API Server
   Port: ${config.port}
   Redis: ${config.redis.host}:${config.redis.port}
   CORS: ${config.cors.origin}
   
   POST   /api/secrets         - Create secret
   GET    /api/secrets/:id     - Get secret metadata
   POST   /api/secrets/:id/decrypt - Retrieve secret
   POST   /api/requests        - Create PQC recipient request
   GET    /api/requests/:id    - Get recipient request
   GET    /api/stats           - API stats
   GET    /health              - Health check
`);

// Graceful shutdown
process.on('SIGTERM', async () => {
  console.log('SIGTERM received, shutting down gracefully...');
  await redis.quit();
  process.exit(0);
});

process.on('SIGINT', async () => {
  console.log('SIGINT received, shutting down gracefully...');
  await redis.quit();
  process.exit(0);
});
