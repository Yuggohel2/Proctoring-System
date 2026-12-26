#!/usr/bin/env node
/**
 * CI Guardrail: Ensures tests/security/ and tests/integration/ NEVER mock
 * critical boundaries (better-sqlite3, onnxruntime-node, child_process, docker).
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');
const TARGET_DIRS = [
  path.join(ROOT, 'tests/security'),
  path.join(ROOT, 'tests/integration'),
];

const FORBIDDEN_MODULES = [
  'better-sqlite3',
  'onnxruntime-node',
  'child_process',
  'node:child_process',
  'docker',
];

const MOCK_PATTERN = new RegExp(
  String.raw`\b(?:vi\.mock|vi\.doMock|jest\.mock|jest\.doMock|mock\.module)\s*\(\s*['"\`](?:${FORBIDDEN_MODULES.map((m) => m.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})(?:/[^'"\`]*)?['"\`]`,
  'g'
);

function walk(dir) {
  if (!fs.existsSync(dir)) return [];
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...walk(full));
    } else if (/\.(ts|tsx|js|jsx|mjs|cjs)$/.test(entry.name)) {
      files.push(full);
    }
  }
  return files;
}

let violations = 0;
for (const dir of TARGET_DIRS) {
  for (const file of walk(dir)) {
    const content = fs.readFileSync(file, 'utf8');
    const matches = content.match(MOCK_PATTERN);
    if (matches && matches.length > 0) {
      violations += matches.length;
      console.error(`[check:no-mocks] FORBIDDEN MOCK in ${path.relative(ROOT, file)}: ${matches.join(', ')}`);
    }
  }
}

if (violations > 0) {
  console.error(`[check:no-mocks] FAILED with ${violations} forbidden mock(s).`);
  process.exit(1);
}

console.log('[check:no-mocks] PASSED: Zero forbidden mocks in tests/security and tests/integration.');
