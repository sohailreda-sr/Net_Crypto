import { pino } from 'pino';

export const logger = pino({
  level: process.env.LOG_LEVEL ?? 'info',
  base: { svc: process.env.SERVICE_NAME ?? 'usdt-gateway' },
  redact: {
    paths: [
      'req.headers.authorization',
      'req.headers["x-signer-signature"]',
      '*.privateKey',
      '*.mnemonic',
    ],
    censor: '[redacted]',
  },
});

export type Logger = typeof logger;
