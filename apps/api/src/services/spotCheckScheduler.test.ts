import { describe, expect, it } from 'vitest';
import { openDatabase } from '../db/index.js';
import { attempts, courses, exams, sessions, users } from '../db/schema.js';
import {
  CohortCorrelationRing,
  SpotCheckScheduler,
  createHeartbeatNonceStore,
} from './spotCheckScheduler.js';

describe('createHeartbeatNonceStore (rolling 2-nonce window)', () => {
  it('accepts current or previous nonce (1 dropped packet) and rejects expired/replayed nonces', () => {
    const store = createHeartbeatNonceStore();
    const n1 = store.issueNonce('att-1');
    expect(store.getCurrentNonce('att-1')).toBe(n1);

    // Step 1: submit n1 -> rotates to [n2, n1]
    const r1 = store.validateAndRotateNonce('att-1', n1);
    expect(r1.valid).toBe(true);
    const n2 = r1.nextNonce!;

    // Step 2: submit n2 -> rotates to [n3, n2], expiring n1
    const r2 = store.validateAndRotateNonce('att-1', n2);
    expect(r2.valid).toBe(true);
    const n3 = r2.nextNonce!;

    // Replaying expired n1 must fail
    expect(store.validateAndRotateNonce('att-1', n1).valid).toBe(false);

    // Previous nonce n2 is still valid ONCE if n3 packet dropped
    const r3 = store.validateAndRotateNonce('att-1', n2);
    expect(r3.valid).toBe(true);
    expect(r3.nextNonce).not.toBe(n3);

    // Replaying previous nonce n2 a SECOND time must be rejected (no infinite reuse!)
    expect(store.validateAndRotateNonce('att-1', n2).valid).toBe(false);
    // Lost n3 is also invalidated after fallback recovery
    expect(store.validateAndRotateNonce('att-1', n3).valid).toBe(false);

    // Unknown attempt fails
    expect(store.validateAndRotateNonce('unknown', n2).valid).toBe(false);
  });

  it('Fix #7: default 0-arg store and { hmacSecret, nowFn } survive restart cache miss, rotate gen+1, and reject replay/tamper/stale', () => {
    // 1) Default 0-arg constructor shares per-process fallback secret across restart
    const storeBefore0 = createHeartbeatNonceStore();
    const n1Default = storeBefore0.issueNonce('att-zero');
    const storeAfter0 = createHeartbeatNonceStore();
    const recovered0 = storeAfter0.validateAndRotateNonce('att-zero', n1Default);
    expect(recovered0.valid).toBe(true);
    expect(recovered0.nextNonce).toBeTruthy();
    expect(recovered0.nextNonce!.startsWith('2.')).toBe(true);

    // 2) Explicit { hmacSecret, nowFn, maxRestartAgeMs }
    let fakeNow = 1_760_000_000_000;
    const secret = 'test-restart-hmac-secret-32-chars-min';
    const preRestart = createHeartbeatNonceStore({ hmacSecret: secret, nowFn: () => fakeNow });
    const n1 = preRestart.issueNonce('att-r1');
    const step1 = preRestart.validateAndRotateNonce('att-r1', n1);
    expect(step1.valid).toBe(true);
    const n2 = step1.nextNonce!;
    expect(n2.startsWith('2.')).toBe(true);

    // Restart with fresh empty in-memory store
    fakeNow += 5_000;
    const postRestart = createHeartbeatNonceStore({
      hmacSecret: secret,
      nowFn: () => fakeNow,
      maxRestartAgeMs: 60_000,
    });

    // Valid n2 on cache miss -> accepted, rotates to gen+1 (3.), hydrates [n3, n2]
    const rec = postRestart.validateAndRotateNonce('att-r1', n2);
    expect(rec.valid).toBe(true);
    const n3 = rec.nextNonce!;
    expect(n3.startsWith('3.')).toBe(true);
    expect(postRestart.getCurrentNonce('att-r1')).toBe(n3);

    // Now att-r1 is in RAM: replaying older expired n1 MUST fail strictly
    expect(postRestart.validateAndRotateNonce('att-r1', n1).valid).toBe(false);

    // Advance one more step with n3 -> [n4, n3], expiring n2
    const step3 = postRestart.validateAndRotateNonce('att-r1', n3);
    expect(step3.valid).toBe(true);
    expect(step3.nextNonce!.startsWith('4.')).toBe(true);
    expect(postRestart.validateAndRotateNonce('att-r1', n2).valid).toBe(false);

    // Cross-attempt replay on fresh store -> rejected
    const freshStore = createHeartbeatNonceStore({
      hmacSecret: secret,
      nowFn: () => fakeNow,
      maxRestartAgeMs: 60_000,
    });
    expect(freshStore.validateAndRotateNonce('att-other', n2).valid).toBe(false);

    // Forged/tampered MAC or wrong secret -> rejected
    const parts = n2.split('.');
    const badMacChar = parts[3]!.startsWith('a') ? 'b' : 'a';
    const tamperedMac = `${parts[0]}.${parts[1]}.${parts[2]}.${badMacChar}${parts[3]!.slice(1)}`;
    expect(freshStore.validateAndRotateNonce('att-r1', tamperedMac).valid).toBe(false);

    const wrongSecretStore = createHeartbeatNonceStore({
      hmacSecret: 'different-secret-0123456789abcdef',
      nowFn: () => fakeNow,
    });
    expect(wrongSecretStore.validateAndRotateNonce('att-r1', n2).valid).toBe(false);

    // Bad segment formats -> rejected
    for (const malformed of [
      'plain-nonce',
      'a.b.c',
      `0.${parts[1]}.${parts[2]}.${parts[3]}`,
      `1.notanumber.${parts[2]}.${parts[3]}`,
      `1.${parts[1]}.short.${parts[3]}`,
      `1.${parts[1]}.${parts[2]!.toUpperCase()}.${parts[3]}`,
    ]) {
      expect(freshStore.validateAndRotateNonce('att-r1', malformed).valid).toBe(false);
    }

    // Stale timestamp (> maxRestartAgeMs) -> rejected
    fakeNow += 120_000;
    expect(freshStore.validateAndRotateNonce('att-r1', n2).valid).toBe(false);

    // Future timestamp (> now + 60_000) -> rejected
    const futureStore = createHeartbeatNonceStore({
      hmacSecret: secret,
      nowFn: () => 1_760_000_000_000 - 120_000,
    });
    expect(futureStore.validateAndRotateNonce('att-r1', n2).valid).toBe(false);
  });
});

describe('CohortCorrelationRing (10s window, cohort >= 10, affected >= 30%)', () => {
  it('never dampens when activeCohortSize < 10 even if 100% are affected', () => {
    const ring = new CohortCorrelationRing();
    const t = 1_000_000;
    for (let i = 0; i < 9; i++) {
      ring.recordEvent('exam-1', `att-${i}`, 'network_drop', t);
    }
    expect(ring.isCorrelatedArtifact('exam-1', 'network_drop', t + 500)).toBe(false);
  });

  it('dampens when cohort >= 10 and >= 30% affected within 10s, and expires after 10s', () => {
    const ring = new CohortCorrelationRing();
    const t = 1_000_000;
    for (let i = 0; i < 10; i++) {
      ring.recordHeartbeat('exam-1', `att-${i}`, t);
    }
    // 2/10 = 20% -> not correlated
    ring.recordEvent('exam-1', 'att-0', 'network_drop', t + 100);
    ring.recordEvent('exam-1', 'att-1', 'network_drop', t + 200);
    expect(ring.isCorrelatedArtifact('exam-1', 'network_drop', t + 500)).toBe(false);

    // 3/10 = 30% -> correlated!
    ring.recordEvent('exam-1', 'att-2', 'network_drop', t + 300);
    expect(ring.isCorrelatedArtifact('exam-1', 'network_drop', t + 500)).toBe(true);

    // After 10s window expires -> false
    expect(ring.isCorrelatedArtifact('exam-1', 'network_drop', t + 12_000)).toBe(false);
  });
});

describe('SpotCheckScheduler (serverMeanLuma < 140 luminance gating & overdue expiry)', () => {
  it('issues SCREEN_LUMINANCE (4s + tintRgb) when serverMeanLuma < 140 and SILENT_KEYFRAME (10s) when >= 140', () => {
    const { db, sqlite } = openDatabase(':memory:');
    try {
      const now = 1_700_000_000_000;
      db.insert(users)
        .values([
          {
            id: 'p1',
            role: 'PROFESSOR',
            enrollmentNo: 'P1',
            name: 'Prof',
            email: 'p@t.edu',
            passwordHash: 'h',
            dobSource: 'ERP_VERIFIED',
            isAdultVerified: true,
            createdAt: now,
          },
          {
            id: 's1',
            role: 'STUDENT',
            enrollmentNo: 'S1',
            name: 'Stu',
            email: 's@t.edu',
            passwordHash: 'h',
            dobSource: 'ERP_VERIFIED',
            isAdultVerified: true,
            createdAt: now,
          },
        ])
        .run();
      db.insert(sessions)
        .values({
          id: 'sess-1',
          userId: 's1',
          tokenHash: 't1',
          ipPrefix: '127.0.0',
          userAgentHash: 'ua',
          createdAt: now,
          expiresAt: now + 3600_000,
        })
        .run();
      db.insert(courses)
        .values({ id: 'c1', code: 'CS1', title: 'CS', professorId: 'p1' })
        .run();
      db.insert(exams)
        .values({
          id: 'e1',
          courseId: 'c1',
          title: 'Exam',
          status: 'ACTIVE',
          startsAt: now,
          endsAt: now + 3600_000,
          durationMin: 60,
          createdAt: now,
        })
        .run();
      db.insert(attempts)
        .values({
          id: 'att-1',
          examId: 'e1',
          studentId: 's1',
          status: 'IN_PROGRESS',
          activeSessionId: 'sess-1',
          questionOrderSeed: 'seed',
          consentAcceptedAt: now,
          consentVersion: 'v1',
          consentIpHash: 'ip',
          startedAt: now,
          endsAt: now + 3600_000,
        })
        .run();

      const scheduler = new SpotCheckScheduler({ db, randomFn: () => 0.2 });
      const times = scheduler.initScheduleForAttempt('att-1', now, now + 3600_000);
      expect(times.length).toBe(2);

      // Before first scheduled time -> undefined
      expect(
        scheduler.maybeIssueSpotCheck({
          attemptId: 'att-1',
          startedAt: now,
          endsAt: now + 3600_000,
          serverMeanLuma: 85,
          nowMs: times[0]! - 1000,
        }),
      ).toBeUndefined();

      // At first scheduled time with dim room (< 140) -> SCREEN_LUMINANCE (4s + tintRgb)
      const sc1 = scheduler.maybeIssueSpotCheck({
        attemptId: 'att-1',
        startedAt: now,
        endsAt: now + 3600_000,
        serverMeanLuma: 85,
        nowMs: times[0]!,
      });
      expect(sc1).toBeDefined();
      expect(sc1!.livenessType).toBe('SCREEN_LUMINANCE');
      expect(sc1!.deadlineMs).toBe(4_000);
      expect(sc1!.tintRgb).toHaveLength(3);

      // Recovering on next heartbeat 1.5s later re-delivers SAME nonce with remaining deadline (2.5s, never extended)
      const sc1Recovered = scheduler.maybeIssueSpotCheck({
        attemptId: 'att-1',
        startedAt: now,
        endsAt: now + 3600_000,
        serverMeanLuma: 85,
        nowMs: times[0]! + 1_500,
      });
      expect(sc1Recovered).toBeDefined();
      expect(sc1Recovered!.nonce).toBe(sc1!.nonce);
      expect(sc1Recovered!.deadlineMs).toBe(2_500);
      expect(sc1Recovered!.tintRgb).toEqual(sc1!.tintRgb);

      // Expire overdue unclaimed spot check after 5s
      const missed = scheduler.expireOverdueSpotChecks('att-1', times[0]! + 5_000);
      expect(missed).toHaveLength(1);

      // At second scheduled time with bright room (>= 140) -> SILENT_KEYFRAME (10s, no tintRgb)
      const sc2 = scheduler.maybeIssueSpotCheck({
        attemptId: 'att-1',
        startedAt: now,
        endsAt: now + 3600_000,
        serverMeanLuma: 175,
        nowMs: times[1]!,
      });
      expect(sc2).toBeDefined();
      expect(sc2!.livenessType).toBe('SILENT_KEYFRAME');
      expect(sc2!.deadlineMs).toBe(10_000);
      expect(sc2!.tintRgb).toBeUndefined();

      // Claiming sc2 (setting responded_at) must protect it from deadline expiry during ONNX inference
      sqlite
        .prepare(`UPDATE spot_checks SET responded_at = ? WHERE nonce = ?`)
        .run(times[1]! + 9_000, sc2!.nonce);
      expect(scheduler.expireOverdueSpotChecks('att-1', times[1]! + 15_000)).toEqual([]);
    } finally {
      sqlite.close();
    }
  });

  it('recovers abandoned spot-check claims (>60s stale respondedAt) without penalizing as MISSED', () => {
    const now = 1_750_000_000_000;
    const { db, sqlite } = openDatabase(':memory:');
    try {
      db.insert(users)
        .values([
          {
            id: 'prof-ab',
            role: 'PROFESSOR',
            enrollmentNo: 'P-AB',
            name: 'Prof',
            email: 'pab@test.edu',
            passwordHash: 'h',
            dobSource: 'ERP_VERIFIED',
            isAdultVerified: true,
            createdAt: now,
          },
          {
            id: 'stu-ab',
            role: 'STUDENT',
            enrollmentNo: 'S-AB',
            name: 'Stu',
            email: 'sab@test.edu',
            passwordHash: 'h',
            dobSource: 'ERP_VERIFIED',
            isAdultVerified: true,
            createdAt: now,
          },
        ])
        .run();
      db.insert(sessions)
        .values({
          id: 'sess-ab',
          userId: 'stu-ab',
          tokenHash: 'tok-ab',
          ipPrefix: '127.0.0',
          userAgentHash: 'ua',
          createdAt: now,
          expiresAt: now + 3_600_000,
        })
        .run();
      db.insert(courses)
        .values({ id: 'c-ab', code: 'CS-AB', title: 'CS', professorId: 'prof-ab' })
        .run();
      db.insert(exams)
        .values({
          id: 'e-ab',
          courseId: 'c-ab',
          title: 'Midterm',
          status: 'ACTIVE',
          startsAt: now - 120_000,
          endsAt: now + 3_600_000,
          durationMin: 60,
          createdAt: now - 120_000,
        })
        .run();
      db.insert(attempts)
        .values({
          id: 'att-ab',
          examId: 'e-ab',
          studentId: 'stu-ab',
          status: 'IN_PROGRESS',
          activeSessionId: 'sess-ab',
          questionOrderSeed: 'seed-ab',
          consentAcceptedAt: now - 120_000,
          consentVersion: 'v1',
          consentIpHash: 'ip',
          startedAt: now - 120_000,
          endsAt: now + 3_600_000,
        })
        .run();

      sqlite
        .prepare(
          `INSERT INTO spot_checks (id, attempt_id, nonce, liveness_type, expected_params_json, issued_at, deadline_at, responded_at, status)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          'sc-abandoned',
          'att-ab',
          'abandoned-nonce-123',
          'SILENT_KEYFRAME',
          '{}',
          now - 65_000,
          now - 55_000,
          now - 61_000,
          'PENDING',
        );

      const scheduler = new SpotCheckScheduler({ db, randomFn: () => 0.2 });
      const missedIds = scheduler.expireOverdueSpotChecks('att-ab', now);
      expect(missedIds).toEqual([]);

      const recovered = sqlite
        .prepare(`SELECT status, responded_at AS respondedAt, deadline_at AS deadlineAt FROM spot_checks WHERE id = ?`)
        .get('sc-abandoned') as { status: string; respondedAt: number | null; deadlineAt: number };
      expect(recovered.status).toBe('PENDING');
      expect(recovered.respondedAt).toBeNull();
      expect(recovered.deadlineAt).toBeGreaterThan(now);

      const reemitted = scheduler.maybeIssueSpotCheck({
        attemptId: 'att-ab',
        startedAt: now - 120_000,
        endsAt: now + 3_600_000,
        serverMeanLuma: 160,
        nowMs: now,
      });
      expect(reemitted).toBeDefined();
      expect(reemitted!.nonce).toBe('abandoned-nonce-123');
      expect(reemitted!.deadlineMs).toBeGreaterThan(0);
    } finally {
      sqlite.close();
    }
  });
});
