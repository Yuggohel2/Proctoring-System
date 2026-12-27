/**
 * Mock University ERP seed CLI entrypoint.
 * Run with: pnpm seed
 */
import { loadEnv } from '../env.js';
import { openDatabase } from './index.js';
import { seedDatabase } from './seedHelper.js';

async function main() {
  const env = loadEnv();
  const { db, sqlite } = openDatabase(env.SQLITE_DB_PATH);

  await seedDatabase({ db, sqlite });

  sqlite.close();
  console.log('[seed] Seeded 1 professor, 2 courses, 15 adult + 1 minor student, 1 exam, 4 questions.');
}

main().catch((err) => {
  console.error('[seed] ERROR:', err);
  process.exit(1);
});
