/**
 * API Configuration
 */

export const config = {
  port: parseInt(process.env.PORT || '3001', 10),
  redis: {
    host: process.env.REDIS_HOST || 'localhost',
    port: parseInt(process.env.REDIS_PORT || '6379', 10),
    password: process.env.REDIS_PASSWORD,
    db: parseInt(process.env.REDIS_DB || '0', 10),
  },
  cors: {
    origin: process.env.CORS_ORIGIN || 'http://localhost:5173',
  },
  limits: {
    maxSecretSize: 10 * 1024 * 1024, // 10 MB
    maxFileSize: 10 * 1024 * 1024, // 10 MB
  },
  expiry: {
    oneHour: 60 * 60,
    oneDay: 24 * 60 * 60,
    oneWeek: 7 * 24 * 60 * 60,
  },
};
