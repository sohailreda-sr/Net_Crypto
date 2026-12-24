-- Net Crypto — USDT (TRC20) payment gateway, multi-merchant, NON-CUSTODIAL.
-- Users pay straight into the merchant's own receiving wallet. Net Crypto never holds keys or funds.
-- A payment is matched to a user by the sender wallet the user registered BEFORE paying,
-- and/or by the user pasting the transaction ID (verified on-chain).
-- Amounts: USDT micro-units (6 decimals).

-- ===== Merchants & dashboard access ========================================

CREATE TABLE merchants (
  id                             TEXT PRIMARY KEY CHECK (id ~ '^0xMR[0-9]{7}$'),
  name                           TEXT NOT NULL,
  status                         TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended')),
  min_deposit_micro              BIGINT NOT NULL DEFAULT 10000000 CHECK (min_deposit_micro > 0),
  max_per_tx_micro               BIGINT CHECK (max_per_tx_micro > 0),
  -- true: credit as soon as a payment from a registered wallet confirms.
  -- false: wait until the user pastes the TxID (claim).
  auto_credit                    BOOLEAN NOT NULL DEFAULT FALSE,
  max_wallets_per_user           INTEGER NOT NULL DEFAULT 3 CHECK (max_wallets_per_user BETWEEN 1 AND 20),
  webhook_url                    TEXT,
  webhook_secret                 TEXT NOT NULL,
  -- The merchant's own wallet that receives payments. Changes wait 24h (pending) before taking effect.
  receiving_address              TEXT,
  receiving_address_pending      TEXT,
  receiving_pending_effective_at TIMESTAMPTZ,
  created_at                     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Every receiving address a merchant has used. Old ones stay watched for 30 days, so late
-- payments to a previous wallet are still recognised.
CREATE TABLE receiving_addresses (
  address      TEXT PRIMARY KEY,
  merchant_id  TEXT NOT NULL REFERENCES merchants(id),
  active_from  TIMESTAMPTZ NOT NULL DEFAULT now(),
  active_to    TIMESTAMPTZ
);
CREATE INDEX receiving_merchant_idx ON receiving_addresses (merchant_id);

CREATE TABLE merchant_users (
  id             BIGSERIAL PRIMARY KEY,
  merchant_id    TEXT NOT NULL REFERENCES merchants(id),
  email          TEXT NOT NULL UNIQUE,
  name           TEXT,
  password_hash  TEXT NOT NULL,
  totp_secret    TEXT,
  totp_enabled   BOOLEAN NOT NULL DEFAULT FALSE,
  failed_logins  INTEGER NOT NULL DEFAULT 0,
  locked_until   TIMESTAMPTZ,
  last_login_at  TIMESTAMPTZ,
  ui_prefs       JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE sessions (
  token_hash   TEXT PRIMARY KEY,
  user_id      BIGINT NOT NULL REFERENCES merchant_users(id) ON DELETE CASCADE,
  merchant_id  TEXT NOT NULL REFERENCES merchants(id),
  expires_at   TIMESTAMPTZ NOT NULL,
  ip           TEXT,
  user_agent   TEXT,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX sessions_expiry_idx ON sessions (expires_at);

CREATE TABLE api_keys (
  id            BIGSERIAL PRIMARY KEY,
  merchant_id   TEXT NOT NULL REFERENCES merchants(id),
  name          TEXT NOT NULL,
  prefix        TEXT NOT NULL,
  key_hash      TEXT NOT NULL UNIQUE,
  last_used_at  TIMESTAMPTZ,
  revoked_at    TIMESTAMPTZ,
  created_by    BIGINT REFERENCES merchant_users(id),
  created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX api_keys_merchant_idx ON api_keys (merchant_id);

CREATE TABLE merchant_limits (
  merchant_id       TEXT NOT NULL REFERENCES merchants(id),
  scope             TEXT NOT NULL CHECK (scope IN ('merchant','customer')),
  period            TEXT NOT NULL CHECK (period IN ('hour','day','month')),
  max_amount_micro  BIGINT CHECK (max_amount_micro > 0),
  max_count         INTEGER CHECK (max_count > 0),
  PRIMARY KEY (merchant_id, scope, period)
);

-- ===== End users' sending wallets ==========================================

-- A user registers the wallet(s) they pay from. A wallet belongs to one user per merchant
-- at a time. Payments only count for that user if sent AFTER the wallet was registered.
CREATE TABLE user_wallets (
  id           BIGSERIAL PRIMARY KEY,
  merchant_id  TEXT NOT NULL REFERENCES merchants(id),
  user_id      TEXT NOT NULL,
  address      TEXT NOT NULL,
  label        TEXT,
  source       TEXT NOT NULL DEFAULT 'api' CHECK (source IN ('api','dashboard','assign')),
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
  removed_at   TIMESTAMPTZ
);
CREATE UNIQUE INDEX user_wallets_one_owner ON user_wallets (merchant_id, address) WHERE removed_at IS NULL;
CREATE INDEX user_wallets_user_idx ON user_wallets (merchant_id, user_id) WHERE removed_at IS NULL;
CREATE INDEX user_wallets_addr_idx ON user_wallets (address);

-- Wallet registrations refused because another user already owns the wallet (abuse signal).
CREATE TABLE wallet_conflicts (
  id           BIGSERIAL PRIMARY KEY,
  merchant_id  TEXT NOT NULL REFERENCES merchants(id),
  user_id      TEXT NOT NULL,
  address      TEXT NOT NULL,
  owner_user   TEXT NOT NULL,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ===== Payments ============================================================

-- One row per incoming USDT transfer to a merchant's receiving address.
--   success        credited to user_id (callback sent)
--   pending        sender is a registered wallet; waiting for the user to paste the TxID
--   unidentified   sender not registered (or registered after paying): needs a claim review / assignment
--   below_minimum  under the merchant's minimum: not credited
--   blocked        over a limit / max per tx / AML / merchant suspended: held until released
-- "failed" is shown when callback_status = 'failed' (merchant never acknowledged the callback).
CREATE TABLE transactions (
  id               TEXT PRIMARY KEY,
  merchant_id      TEXT NOT NULL REFERENCES merchants(id),
  user_id          TEXT,
  address          TEXT NOT NULL,          -- receiving address
  tx_hash          TEXT NOT NULL,
  log_index        INTEGER NOT NULL,
  from_address     TEXT NOT NULL,
  amount_micro     BIGINT NOT NULL CHECK (amount_micro > 0),
  block_number     BIGINT NOT NULL,
  block_time       TIMESTAMPTZ NOT NULL,
  status           TEXT NOT NULL CHECK (status IN ('success','pending','unidentified','below_minimum','blocked')),
  reason           TEXT,
  matched_by       TEXT CHECK (matched_by IN ('wallet','claim','assign')),
  claimed_by       TEXT,                    -- user who pasted the TxID while it was unidentified
  credit_source    TEXT CHECK (credit_source IN ('auto','claim','merchant_release','ops_release','merchant_assign')),
  callback_status  TEXT NOT NULL DEFAULT 'none' CHECK (callback_status IN ('none','pending','delivered','failed','skipped')),
  aml_result       JSONB,
  note             TEXT,
  completed_at     TIMESTAMPTZ,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tx_hash, log_index),
  CHECK (status IN ('unidentified') OR user_id IS NOT NULL)
);
CREATE INDEX transactions_merchant_idx ON transactions (merchant_id, created_at DESC);
CREATE INDEX transactions_user_idx ON transactions (merchant_id, user_id, created_at DESC);
CREATE INDEX transactions_status_idx ON transactions (merchant_id, status, created_at DESC);
CREATE INDEX transactions_hash_idx ON transactions (tx_hash);

-- Every TxID a user pasted, with the outcome (audit + rate limiting + abuse detection).
CREATE TABLE claims (
  id              BIGSERIAL PRIMARY KEY,
  merchant_id     TEXT NOT NULL REFERENCES merchants(id),
  user_id         TEXT NOT NULL,
  tx_hash         TEXT NOT NULL,
  result          TEXT NOT NULL CHECK (result IN ('processed','not_confirmed','under_review','rejected')),
  reason          TEXT,
  transaction_id  TEXT REFERENCES transactions(id),
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX claims_user_idx ON claims (merchant_id, user_id, created_at DESC);
CREATE INDEX claims_hash_idx ON claims (tx_hash);

-- ===== Callbacks outbox ====================================================

CREATE TABLE webhook_events (
  id               TEXT PRIMARY KEY,
  merchant_id      TEXT NOT NULL REFERENCES merchants(id),
  event_type       TEXT NOT NULL,
  transaction_id   TEXT REFERENCES transactions(id),
  payload          JSONB NOT NULL,
  status           TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','delivered','failed','skipped')),
  attempts         INTEGER NOT NULL DEFAULT 0,
  next_attempt_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_status_code INTEGER,
  last_error       TEXT,
  delivered_at     TIMESTAMPTZ,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX webhook_due_idx ON webhook_events (next_attempt_at) WHERE status = 'pending';
CREATE INDEX webhook_merchant_idx ON webhook_events (merchant_id, created_at DESC);

-- ===== Misc ================================================================

CREATE TABLE kv (
  key         TEXT PRIMARY KEY,
  value       TEXT NOT NULL,
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE audit_log (
  id           BIGSERIAL PRIMARY KEY,
  merchant_id  TEXT REFERENCES merchants(id),
  actor_type   TEXT NOT NULL CHECK (actor_type IN ('merchant_user','ops','system','api')),
  actor        TEXT NOT NULL,
  action       TEXT NOT NULL,
  target       TEXT,
  details      JSONB,
  ip           TEXT,
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX audit_merchant_idx ON audit_log (merchant_id, created_at DESC);
