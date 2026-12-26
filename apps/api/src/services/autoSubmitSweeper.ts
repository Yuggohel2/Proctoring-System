/**
 * Owned by Yug — M1: 15-second auto-submit sweeper for expired IN_PROGRESS attempts.
 */
export function startAutoSubmitSweeper(_intervalMs = 15_000): { stop: () => void } {
  return {
    stop() {
      // M1 implementation will clearInterval
    },
  };
}
