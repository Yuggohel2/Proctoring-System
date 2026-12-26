import { describe, it } from 'vitest';

/**
 * Owned by Yug — Security Tests #1, #2, #10, #11, #15, #16.
 * NEVER mock better-sqlite3, onnxruntime-node, child_process, or docker here.
 */
describe('Security: Yug — Auth & Exam Core (#1, #2, #10, #11, #15, #16)', () => {
  it.todo('#1 BOLA/IDOR: Student A cannot read/submit Student B attempt (403)');
  it.todo('#2 Answer-key leakage: GET /questions never returns answerKeyJson');
  it.todo('#10 Concurrent login lock: second session during IN_PROGRESS revokes/flags HARD');
  it.todo('#11 Atomic double-submit CAS: 5 parallel POST /submit calls run 1 grading job with latest inline answers');
  it.todo('#15 Brute-force protection: 6th failed login within 60s returns 429');
  it.todo('#16 SEB canonical hash check: valid query-preserved hash passes, wrong hash returns 403');
});
