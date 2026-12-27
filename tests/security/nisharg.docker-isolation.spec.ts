import { describe, it } from 'vitest';

/**
 * Owned by Nisharg — Security Tests #4, #5 (split from Mitansh for 4 GB RAM compatibility).
 * NEVER mock better-sqlite3, onnxruntime-node, child_process, or docker here.
 */
describe('Security: Nisharg — Docker Grader Isolation & Score Integrity (#4, #5)', () => {
  it.todo('#4 Client coding-score forgery: tampered submit payload cannot alter server Docker score');
  it.todo('#5 Docker isolation & partial credit: no expectedStdout in container, /tmp wipe, os.killpg, 4 TLEs + 6 ACs = 60%');
});
