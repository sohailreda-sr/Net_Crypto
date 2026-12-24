import { createPool, migrate } from '../db.js';
import { logger } from '../logger.js';

const url = process.env.DATABASE_URL;
if (!url) {
  logger.fatal('DATABASE_URL is required');
  process.exit(1);
}
const db = createPool(url, 2);
migrate(db)
  .then((applied) => logger.info({ applied }, applied.length ? 'migrations applied' : 'database up to date'))
  .catch((e) => {
    logger.fatal({ err: e }, 'migration failed');
    process.exitCode = 1;
  })
  .finally(() => db.end());
