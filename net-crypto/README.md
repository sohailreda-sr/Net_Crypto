# Net Crypto

A **non-custodial** USDT (TRC20) payment gateway with a merchant dashboard.

Users pay **straight into the merchant's own wallet**. Net Crypto never holds keys or funds, never moves money, and pays **no network fees**. It watches the chain, works out who paid, applies the merchant's rules and sends a signed callback.

## How a payment is matched to a user

1. **The user registers the wallet they pay from** (once): `POST /v1/users/{user_id}/wallets`.
2. **The user pays** to the merchant's receiving address (`GET /v1/deposit-address`, one QR for everyone).
3. **The user pastes the transaction ID**: `POST /v1/claims`. Net Crypto verifies it on-chain and credits it.

A claim is credited only if **all** of these are true:

| Check | Why |
|---|---|
| Transaction exists and is **solidified** (irreversible) | can't be reversed after crediting |
| Token is the **official USDT contract** | fake "USDT" tokens are rejected |
| Recipient is **this merchant's receiving address** | can't claim a payment made to someone else |
| Transaction **succeeded** | reverted transactions don't count |
| **Sender is a wallet registered to this user** | nobody can claim another person's payment |
| Wallet was registered **before** the payment | can't register a wallet after spotting its payment on Tronscan |
| TxID **not already credited** | no double credit (`tx_hash + log_index` is unique, row-locked) |
| Amount ≥ minimum, within limits, AML clear | merchant rules |

**Auto-credit (optional, per merchant).** Credit payments from registered wallets as soon as they confirm. The TxID becomes optional.

### Wallet registry rules
- One wallet belongs to **one user** per merchant. Another user's attempt is refused and logged as a **wallet conflict** (abuse signal in `/ops`).
- **Max wallets per user** is configurable (default 3).
- **Refused:** smart-contract addresses, configured exchange hot wallets (`EXCHANGE_ADDRESSES`), and any merchant's receiving address.
- Removing a wallet stops matching payments sent after removal.

## Statuses

| Status | Meaning | Callback |
|---|---|---|
| `success` | Credited to the user | ✅ |
| `pending` *(Awaiting TxID)* | From a registered wallet; waiting for the user's TxID (when auto-credit is off) | — |
| `unidentified` | Sender wasn't registered to anyone before paying → support assigns it in the dashboard | — |
| `below_minimum` | Under the merchant's minimum (≥ 10 USDT); not credited | ✅ |
| `blocked` | Over a limit / max per tx / AML / merchant suspended; held until released | ✅ |
| `failed` | Credited, but the merchant's callback endpoint never accepted it | resend |

### Claim results (`POST /v1/claims`, HTTP 200)

| `result` | `reason` | What to tell the user |
|---|---|---|
| `processed` | — | Check `transaction.status`; credit only on `success` |
| `not_confirmed` | — | "Not confirmed yet, try again in a minute" |
| `under_review` | `sender_not_registered` | "Your wallet wasn't registered before paying; we're reviewing it" |
| `rejected` | `not_found`, `failed_on_chain`, `not_usdt`, `wrong_recipient`, `belongs_to_another_user` | Show `message` |

Claims are rate-limited (`CLAIMS_PER_USER_PER_HOUR`, default 20).

## Merchant dashboard
- **Overview:** status ticker, configurable key metrics, volume chart, *Needs attention* (unidentified, awaiting TxID, blocked, below minimum), receiving-wallet panel, status breakdown, top customers. *Customize* to show, hide and reorder widgets.
- **Transactions:** status tabs, search, configurable columns, a detail panel showing who registered the sender wallet and every TxID claim. Actions: **Assign** (unidentified → user, optionally linking the wallet), **Credit now** (pending), **Release** (blocked / below minimum), **Resend callback**.
- **Customers:** each user's registered wallets (add/remove) and recent payments.
- **Receiving wallet:** the merchant's own address and QR. Changes need **2FA + 24 h delay** (cancellable). Old addresses stay watched for 30 days.
- **Rules & limits:** auto-credit on/off, max wallets per user, minimum deposit, max per transaction, hourly/daily/monthly amount and frequency limits (whole account and per customer).
- **API keys** (shown once, stored hashed), **Callbacks** (URL, secret, test, delivery log), **Settings** (2FA, password, activity log).

**Ops console (`/ops`):** create and suspend merchants, compliance holds (only ops can release AML holds), unidentified payments across merchants, the TxID claims log, wallet conflicts, callbacks.

## Merchant API
Auth: `Authorization: Bearer nc_live_…`

| Method | Path | |
|---|---|---|
| GET | `/v1/deposit-address` | Receiving address, `qr_png_url`, `min_deposit`, `message` |
| GET | `/v1/deposit-address/qr.png?size=320` | QR of the address |
| POST | `/v1/users/{user_id}/wallets` `{"address":"T…","label":"TronLink"}` | Register a sending wallet (201 new, 200 already theirs, 409 `wallet_taken` / `too_many_wallets`, 422 `exchange_wallet` / `contract_address`) |
| GET | `/v1/users/{user_id}/wallets` | List |
| DELETE | `/v1/users/{user_id}/wallets/{address}` | Remove |
| POST | `/v1/claims` `{"user_id":"u_10492","tx_hash":"…"}` | Verify a pasted TxID |
| GET | `/v1/transactions?user_id=&status=&since=&limit=` / `/v1/transactions/{id}` | Read |

### Callback
`POST` to the merchant URL. Headers: `x-netcrypto-event-id`, `x-netcrypto-timestamp`, `x-netcrypto-signature: v1=<hex>`.
```json
{
  "event": "transaction.updated",
  "transaction_id": "txn_653434…",
  "merchant_id": "0xMR5887653",
  "user_id": "u_10492",
  "status": "success",
  "reason": null,
  "amount": "50.00",
  "currency": "USDT",
  "network": "TRC20",
  "tx_hash": "a1b2…",
  "from_address": "T…",
  "created_at": "…",
  "updated_at": "…"
}
```
Verify the HMAC on the **raw** body (`v1=` + HMAC-SHA256(secret, `${ts}.${rawBody}`)), reject anything older than 5 minutes, credit **once per `transaction_id`** and only when `status = "success"`, then reply `2xx`.

## Security model
- **No keys, no custody.** Funds land in the merchant's wallet. There's nothing on our servers that can move money.
- **Anti-theft claim rules** (above), per-user claim rate limit, wallet-conflict logging.
- **Receiving-wallet changes:** 2FA + 24 h delay + audit log, so a stolen dashboard login can't silently redirect payments.
- **Dashboard:** scrypt passwords, TOTP 2FA, lockout after 5 failed logins, HttpOnly/SameSite=Strict session cookie, CSRF header, strict CSP, self-hosted fonts.
- **Data integrity:** idempotent ingestion, row locks on every status change, DB time limits (lock 5 s, query 30 s), automatic retry on deadlock.
- **Callbacks:** per-merchant HMAC secrets; public HTTPS URLs only (no internal hosts).

## Deploy
```bash
cp .env.example .env          # fill DATABASE_URL, POSTGRES_PASSWORD, ADMIN_TOKEN, TRONGRID_API_KEY
docker compose up -d --build  # postgres, migrate, api, watcher, dispatcher
docker compose exec api node dist/bin/merchant-create.js "NetWallet" owner@netwallet.co
```
The merchant then signs in at `/`, turns on 2FA, sets the receiving wallet, creates an API key and adds the callback URL. Expose only `api`, behind HTTPS.

**Test on Nile first:** set `TRON_FULL_HOST=https://nile.trongrid.io` and the Nile USDT contract. Then:
1. Register a wallet.
2. Pay 5 USDT → `below_minimum`.
3. Pay 20 USDT → paste the TxID → `success` + callback.
4. Pay from an unregistered wallet → `unidentified` → assign it in the dashboard.

## POC on Render (Nile testnet)
`render.yaml` creates one web service running `node dist/bin/all.js` (migrations + API + watcher + callbacks in one process) and a Postgres database.
1. Push the project to a GitHub repo → Render → **New → Blueprint** → pick the repo.
2. Enter `TRONGRID_API_KEY` when asked (free at trongrid.io). Keep the **Starter** plan: the free plan sleeps and stops the watcher.
3. After deploy, open the service **Shell**: `node dist/bin/merchant-create.js "NetWallet" you@netwallet.co`
4. Sign in at `https://<service>.onrender.com/`. The ops console is at `/ops` (token: the `ADMIN_TOKEN` value in Render → Environment).

For production, split into separate api / watcher / dispatcher services (see `docker-compose.yml`) and switch `TRON_FULL_HOST` / `USDT_CONTRACT` to mainnet.

## Development
```bash
npm ci && npm run typecheck
TEST_DATABASE_URL=postgres://user@localhost:5432/postgres npm test
```
The tests run on real Postgres with a simulated TRON chain. They cover the wallet registry rules, every claim result, the "registered after paying" theft case, concurrent claims (credited once), limits, AML holds, auto-credit, assign/credit/release, signed callbacks, receiving-wallet changes and the 24 h delay, dashboard, ops, and deadlock retry.
