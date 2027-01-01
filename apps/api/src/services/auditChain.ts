
import crypto from 'node:crypto';
import type { SqliteConnection } from '../db/index.js';
import { canonicalJson } from '@proctor/shared';
import type {
  AppendAuditActionSync,
  AuditActionInput,
} from '../contracts/codingAndAudit.js';

const GENESIS_PREFIX = 'GENESIS:';

function sha256(value: string): string {
  return crypto.createHash('sha256').update(value, 'utf8').digest('hex');
}

function getGenesisHash(attemptId: string): string {
  return sha256(`${GENESIS_PREFIX}${attemptId}`);
}

export interface AuditChainVerification {
  valid: boolean;
  checkedEntries: number;
  brokenEntryId: string | null;
}

export function createAuditChainService(
  sqlite: SqliteConnection,
  nowFn: () => number = () => Date.now(),
): {
  appendAuditActionSync: AppendAuditActionSync;
  verifyAuditChain: (attemptId: string) => AuditChainVerification;
} {
  const appendTransaction = sqlite.transaction((input: AuditActionInput) => {
    const id = crypto.randomUUID();
    const createdAt = nowFn();

    const note = input.note ?? '';
    const marksBefore = input.marksBefore ?? null;
    const marksAfter = input.marksAfter ?? null;
    const evidenceSha256List = input.evidenceSha256List ?? [];

    const previous = sqlite
      .prepare(
        `SELECT entry_hash
         FROM audit_actions
         WHERE attempt_id = ?
         ORDER BY rowid DESC
         LIMIT 1`,
      )
      .get(input.attemptId) as { entry_hash: string } | undefined;

    const prevHash = previous?.entry_hash ?? getGenesisHash(input.attemptId);

    const payload = {
      id,
      attemptId: input.attemptId,
      actorId: input.actorId,
      actionType: input.actionType,
      note,
      marksBefore,
      marksAfter,
      evidenceSha256List,
      createdAt,
    };

    const entryHash = sha256(
      `${prevHash}|${canonicalJson(payload)}`,
    );

    sqlite
      .prepare(
        `INSERT INTO audit_actions (
          id,
          attempt_id,
          actor_id,
          action_type,
          note,
          marks_before,
          marks_after,
          evidence_sha256_json,
          prev_hash,
          entry_hash,
          created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        input.attemptId,
        input.actorId,
        input.actionType,
        note,
        marksBefore,
        marksAfter,
        JSON.stringify(evidenceSha256List),
        prevHash,
        entryHash,
        createdAt,
      );

    return { id, entryHash };
  });

  const appendAuditActionSync: AppendAuditActionSync = (input) =>
    appendTransaction.immediate(input);

  function verifyAuditChain(attemptId: string): AuditChainVerification {
    const rows = sqlite
      .prepare(
        `SELECT
          id,
          attempt_id,
          actor_id,
          action_type,
          note,
          marks_before,
          marks_after,
          evidence_sha256_json,
          prev_hash,
          entry_hash,
          created_at
        FROM audit_actions
        WHERE attempt_id = ?
        ORDER BY rowid ASC`,
      )
      .all(attemptId) as Array<{
        id: string;
        attempt_id: string;
        actor_id: string;
        action_type: string;
        note: string;
        marks_before: number | null;
        marks_after: number | null;
        evidence_sha256_json: string;
        prev_hash: string;
        entry_hash: string;
        created_at: number;
      }>;

    let expectedPrevHash = getGenesisHash(attemptId);

    for (const [i, row] of rows.entries()) {
      // Verify previous hash linkage.
      if (row.prev_hash !== expectedPrevHash) {
        return {
          valid: false,
          checkedEntries: i + 1,
          brokenEntryId: row.id,
        };
      }

      // Validate stored evidence hashes.
      let evidenceSha256List: string[];

      try {
        const parsed: unknown = JSON.parse(row.evidence_sha256_json);

        if (
          !Array.isArray(parsed) ||
          !parsed.every((item) => typeof item === 'string')
        ) {
          throw new Error('Invalid evidence hash list');
        }

        evidenceSha256List = parsed;
      } catch {
        return {
          valid: false,
          checkedEntries: i + 1,
          brokenEntryId: row.id,
        };
      }

      // Reconstruct the original audit payload.
      const payload = {
        id: row.id,
        attemptId: row.attempt_id,
        actorId: row.actor_id,
        actionType: row.action_type,
        note: row.note,
        marksBefore: row.marks_before,
        marksAfter: row.marks_after,
        evidenceSha256List,
        createdAt: row.created_at,
      };

      // Recalculate and verify the entry hash.
      const expectedHash = sha256(
        `${expectedPrevHash}|${canonicalJson(payload)}`,
      );

      if (row.entry_hash !== expectedHash) {
        return {
          valid: false,
          checkedEntries: i + 1,
          brokenEntryId: row.id,
        };
      }

      expectedPrevHash = row.entry_hash;
    }

    return {
      valid: true,
      checkedEntries: rows.length,
      brokenEntryId: null,
    };
  }

  return {
    appendAuditActionSync,
    verifyAuditChain,
  };
}
