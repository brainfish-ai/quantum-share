/**
 * API Routes
 */

import { Hono } from 'hono';
import { cors } from 'hono/cors';
import { z } from 'zod';
import { config } from './config.js';
import {
  storeSecret,
  getSecret,
  deleteSecret,
  secretExists,
  getSecretTTL,
  storeRecipientRequest,
  getRecipientRequest,
} from './redis.js';
import type { EncryptedData, SecretMetadata } from '@quantum-share/crypto';

const app = new Hono();

// CORS middleware
app.use(
  '*',
  cors({
    origin: config.cors.origin,
    credentials: true,
  })
);

// Health check
app.get('/health', (c) => {
  return c.json({ status: 'ok', timestamp: Date.now() });
});

// Validation schemas
const createSecretSchema = z.object({
  encrypted: z.object({
    mode: z.enum(['classic', 'pqc']),
    ciphertext: z.string(),
    nonce: z.string(),
    algorithm: z.string(),
    mlKemCiphertext: z.string().optional(),
  }),
  expiry: z.enum(['1h', '1d', '1w']),
  oneTime: z.boolean().default(true),
  hasPassphrase: z.boolean().default(false),
  isFile: z.boolean().default(false),
  fileName: z.string().optional(),
  fileSize: z.number().optional(),
});

const createRequestSchema = z.object({
  publicKey: z.string(),
  expiry: z.enum(['1h', '1d', '1w']),
});

// Create a new secret
app.post('/api/secrets', async (c) => {
  try {
    const body = await c.req.json();
    const { encrypted, expiry, oneTime, hasPassphrase, isFile, fileName, fileSize } =
      createSecretSchema.parse(body);

    // Generate secret ID
    const { generateId } = await import('@quantum-share/crypto');
    const id = generateId();

    // Calculate TTL
    const ttlMap = {
      '1h': config.expiry.oneHour,
      '1d': config.expiry.oneDay,
      '1w': config.expiry.oneWeek,
    };
    const ttl = ttlMap[expiry];

    // Store secret
    const secretData = {
      encrypted,
      metadata: {
        id,
        mode: encrypted.mode,
        hasPassphrase,
        expiresAt: Date.now() + ttl * 1000,
        oneTime,
        isFile,
        fileName,
        fileSize,
        createdAt: Date.now(),
      } as SecretMetadata,
    };

    await storeSecret(id, secretData, ttl);

    return c.json({
      id,
      expiresAt: secretData.metadata.expiresAt,
      oneTime,
      mode: encrypted.mode,
    });
  } catch (error) {
    console.error('Create secret error:', error);
    if (error instanceof z.ZodError) {
      return c.json({ error: 'Invalid request', details: error.errors }, 400);
    }
    return c.json({ error: 'Failed to create secret' }, 500);
  }
});

// Get secret metadata
app.get('/api/secrets/:id', async (c) => {
  try {
    const id = c.req.param('id');

    const exists = await secretExists(id);
    if (!exists) {
      return c.json({ error: 'Secret not found or expired' }, 404);
    }

    const secretData = await getSecret(id);
    if (!secretData) {
      return c.json({ error: 'Secret not found or expired' }, 404);
    }

    const ttl = await getSecretTTL(id);

    return c.json({
      metadata: secretData.metadata,
      ttl,
    });
  } catch (error) {
    console.error('Get secret metadata error:', error);
    return c.json({ error: 'Failed to get secret' }, 500);
  }
});

// Retrieve and decrypt secret
app.post('/api/secrets/:id/decrypt', async (c) => {
  try {
    const id = c.req.param('id');

    const secretData = await getSecret(id);
    if (!secretData) {
      return c.json({ error: 'Secret not found or expired' }, 404);
    }

    // If one-time, delete immediately
    if (secretData.metadata.oneTime) {
      await deleteSecret(id);
    }

    return c.json({
      encrypted: secretData.encrypted,
      metadata: secretData.metadata,
    });
  } catch (error) {
    console.error('Decrypt secret error:', error);
    return c.json({ error: 'Failed to decrypt secret' }, 500);
  }
});

// Create recipient request (PQC mode)
app.post('/api/requests', async (c) => {
  try {
    const body = await c.req.json();
    const { publicKey, expiry } = createRequestSchema.parse(body);

    const { generateId } = await import('@quantum-share/crypto');
    const requestId = generateId();

    const ttlMap = {
      '1h': config.expiry.oneHour,
      '1d': config.expiry.oneDay,
      '1w': config.expiry.oneWeek,
    };
    const ttl = ttlMap[expiry];

    await storeRecipientRequest(requestId, publicKey, ttl);

    return c.json({
      requestId,
      expiresAt: Date.now() + ttl * 1000,
    });
  } catch (error) {
    console.error('Create request error:', error);
    if (error instanceof z.ZodError) {
      return c.json({ error: 'Invalid request', details: error.errors }, 400);
    }
    return c.json({ error: 'Failed to create request' }, 500);
  }
});

// Get recipient request
app.get('/api/requests/:requestId', async (c) => {
  try {
    const requestId = c.req.param('requestId');

    const request = await getRecipientRequest(requestId);
    if (!request) {
      return c.json({ error: 'Request not found or expired' }, 404);
    }

    return c.json(request);
  } catch (error) {
    console.error('Get request error:', error);
    return c.json({ error: 'Failed to get request' }, 500);
  }
});

// Stats endpoint
app.get('/api/stats', (c) => {
  return c.json({
    version: '1.0.0',
    modes: ['classic', 'pqc'],
    algorithms: {
      classic: 'XChaCha20-Poly1305',
      pqc: 'Hybrid X25519 + ML-KEM-768',
    },
    limits: {
      maxSecretSize: config.limits.maxSecretSize,
      maxFileSize: config.limits.maxFileSize,
    },
  });
});

export { app };
