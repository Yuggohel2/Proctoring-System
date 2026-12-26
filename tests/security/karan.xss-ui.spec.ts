import { describe, it } from 'vitest';

/**
 * Owned by Karan — Security Test #13.
 * NEVER mock better-sqlite3, onnxruntime-node, child_process, or docker here.
 */
describe('Security: Karan — XSS & UI Safety (#13)', () => {
  it.todo('#13 Stored XSS: DOMPurify neutralizes <script> and <img onerror=...> in imported question markdown');
});
