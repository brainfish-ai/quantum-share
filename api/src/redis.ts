/**
 * Redis client for secret storage
 */

import Redis from 'ioredis';
import { config } from './config.js';

export const redis = new Redis({
  host: config.redis.host,
  port: config.redis.port,
  password: config.redis.password,
  db: config.redis.db,
  lazyConnect: true,
});

redis.on('error', (err) => {
  console.error('Redis error:', err);
});

redis.on('connect', () => {
  console.log('Connected to Redis');
});

/**
 * Store a secret with expiry
 */
export async function storeSecret(
  id: string,
  data: any,
  ttl: number
): Promise<void> {
  await redis.setex(`secret:${id}`, ttl, JSON.stringify(data));
}

/**
 * Get a secret
 */
export async function getSecret(id: string): Promise<any | null> {
  const data = await redis.get(`secret:${id}`);
  return data ? JSON.parse(data) : null;
}

/**
 * Delete a secret (burn after read)
 */
export async function deleteSecret(id: string): Promise<void> {
  await redis.del(`secret:${id}`);
}

/**
 * Check if secret exists
 */
export async function secretExists(id: string): Promise<boolean> {
  const exists = await redis.exists(`secret:${id}`);
  return exists === 1;
}

/**
 * Get TTL for a secret
 */
export async function getSecretTTL(id: string): Promise<number> {
  return await redis.ttl(`secret:${id}`);
}

/**
 * Store recipient request (PQC mode)
 */
export async function storeRecipientRequest(
  requestId: string,
  publicKey: string,
  ttl: number
): Promise<void> {
  await redis.setex(
    `request:${requestId}`,
    ttl,
    JSON.stringify({
      publicKey,
      createdAt: Date.now(),
      expiresAt: Date.now() + ttl * 1000,
    })
  );
}

/**
 * Get recipient request
 */
export async function getRecipientRequest(
  requestId: string
): Promise<{ publicKey: string; createdAt: number; expiresAt: number } | null> {
  const data = await redis.get(`request:${requestId}`);
  return data ? JSON.parse(data) : null;
}

/**
 * Delete recipient request
 */
export async function deleteRecipientRequest(requestId: string): Promise<void> {
  await redis.del(`request:${requestId}`);
}
