/**
 * Create a merchant and its owner login from the command line.
 *   DATABASE_URL=... node dist/bin/merchant-create.js "NetWallet" owner@netwallet.co "Owner Name"
 * Prints the merchant ID and a one-time temporary password.
 */
import { createPool } from '../db.js';
import { createMerchant } from '../merchants.js';

const [name, email, ownerName] = process.argv.slice(2);
if (!process.env.DATABASE_URL || !name || !email) {
  process.stderr.write('usage: DATABASE_URL=... merchant-create "<merchant name>" <owner email> ["<owner name>"]\n');
  process.exit(1);
}
const db = createPool(process.env.DATABASE_URL, 1);
try {
  const r = await createMerchant(db, { name, ownerEmail: email, ownerName, actor: 'cli' });
  process.stdout.write(
    `Merchant created\n  merchant_id:        ${r.merchant_id}\n  login:              ${r.email}\n  temporary password: ${r.temporary_password}\n` +
      `Ask the owner to sign in, change the password and turn on 2FA.\n`,
  );
} catch (e) {
  process.stderr.write(`failed: ${(e as Error).message}\n`);
  process.exitCode = 1;
} finally {
  await db.end();
}
