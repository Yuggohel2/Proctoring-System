import { buildServer } from './server.js';
import { startAutoSubmitSweeper } from './services/autoSubmitSweeper.js';

async function main() {
  const { app, env } = await buildServer();
  const sweeper = startAutoSubmitSweeper();

  const shutdown = async () => {
    sweeper.stop();
    await app.close();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);

  await app.listen({ port: env.PORT, host: env.HOST });
}

main().catch((err) => {
  console.error('[api] Fatal startup error:', err);
  process.exit(1);
});
