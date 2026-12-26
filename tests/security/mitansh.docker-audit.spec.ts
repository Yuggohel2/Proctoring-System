import { describe, it } from 'vitest';

/**
 * Owned by Mitansh — Security Tests #3, #4, #5, #14, #17.
 * NEVER mock better-sqlite3, onnxruntime-node, child_process, or docker here.
 */
describe('Security: Mitansh — Docker Grader, CSV & Audit Chain (#3, #4, #5, #14, #17)', () => {
  it.todo('#3 Hidden-test leakage: GET /questions & /run-sample never expose hiddenTestsJson or expectedStdout');
  it.todo('#4 Client coding-score forgery: tampered submit payload cannot alter server Docker score');
  it.todo('#5 Docker isolation & partial credit: no expectedStdout in container, /tmp wipe, os.killpg, 4 TLEs + 6 ACs = 60%');
  it.todo('#14 CSV formula injection: leading single quote prefixes =, +, -, @, tab, CR');
  it.todo('#17 At-rest AES-256-GCM encryption & per-attempt audit chain tamper detection');
});
