import { z } from 'zod';

const bool = (def: boolean) =>
  z
    .string()
    .optional()
    .transform((v) => (v === undefined || v === '' ? def : v === 'true' || v === '1'));

const base = z.object({
  NODE_ENV: z.string().default('production'),
  LOG_LEVEL: z.string().default('info'),
  DATABASE_URL: z.string().min(1),
});

const tron = z.object({
  TRON_FULL_HOST: z.string().url().default('https://api.trongrid.io'),
  TRONGRID_API_KEY: z.string().optional(),
  // Official USDT TRC20 contract on mainnet. Override for Nile testnet.
  USDT_CONTRACT: z.string().default('TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t'),
});

const aml = z.object({
  AML_MODE: z.enum(['none', 'denylist']).default('denylist'),
  AML_DENYLIST: z.string().default(''), // comma-separated base58 addresses
});

const api = base.merge(tron).merge(aml).extend({
  PORT: z.coerce.number().default(8080),
  HOST: z.string().default('0.0.0.0'),
  // Net Crypto operations console (/ops)
  ADMIN_TOKEN: z.string().min(32),
  // Floor for every merchant's minimum deposit
  PLATFORM_MIN_DEPOSIT_USDT: z.coerce.number().positive().default(10),
  // Exchange / custodial hot wallets that can never be registered as a user's own wallet (comma-separated)
  EXCHANGE_ADDRESSES: z.string().default(''),
  COOKIE_SECURE: bool(true),
  SESSION_TTL_HOURS: z.coerce.number().default(12),
  WALLET_CHANGE_DELAY_HOURS: z.coerce.number().default(24),
  // Claims a single user may submit per hour (abuse protection)
  CLAIMS_PER_USER_PER_HOUR: z.coerce.number().default(20),
});

const watcher = base.merge(tron).merge(aml).extend({
  WATCHER_POLL_MS: z.coerce.number().default(5000),
  // How long a previous receiving address keeps being watched after a wallet change
  WATCH_RETIRED_DAYS: z.coerce.number().default(30),
});

const dispatcher = base.extend({
  WEBHOOK_MAX_ATTEMPTS: z.coerce.number().default(25),
  WEBHOOK_TIMEOUT_MS: z.coerce.number().default(10_000),
});

export type ApiConfig = z.infer<typeof api>;
export type WatcherConfig = z.infer<typeof watcher>;
export type DispatcherConfig = z.infer<typeof dispatcher>;

function parse<T extends z.ZodTypeAny>(schema: T, env = process.env): z.infer<T> {
  const r = schema.safeParse(env);
  if (!r.success) {
    const msg = r.error.issues.map((i) => `  ${i.path.join('.')}: ${i.message}`).join('\n');
    throw new Error(`Invalid configuration:\n${msg}`);
  }
  return r.data;
}

export const loadConfig = {
  api: (env?: NodeJS.ProcessEnv) => parse(api, env),
  watcher: (env?: NodeJS.ProcessEnv) => parse(watcher, env),
  dispatcher: (env?: NodeJS.ProcessEnv) => parse(dispatcher, env),
};
