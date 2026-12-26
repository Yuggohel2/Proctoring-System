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
});
