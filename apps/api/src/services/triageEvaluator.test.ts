import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { openDatabase } from '../db/index.js';
import { attempts, courses, exams, sessions, users, violationEvents } from '../db/schema.js';
import { createTriageEvaluator } from './triageEvaluator.js';

function createDbWithAttempt(
  accommodations: Record<string, boolean> = {},
  examPolicy: Record<string, unknown> = {},
) {
  const { db, sqlite } = openDatabase(':memory:');
  const now = Date.now();

  db.insert(users)
    .values([
      {
        id: 'prof-1',
        role: 'PROFESSOR',
        enrollmentNo: 'P1',
        name: 'Prof',
        email: 'p@test.edu',
        passwordHash: 'h',
        dobSource: 'ERP_VERIFIED',
        isAdultVerified: true,
        createdAt: now,
      },
      {
        id: 'stu-1',
        role: 'STUDENT',
        enrollmentNo: 'S1',
        name: 'Stu',
        email: 's@test.edu',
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
      userId: 'stu-1',
      tokenHash: 'tok-1',
      ipPrefix: '127.0.0',
      userAgentHash: 'ua',
      createdAt: now,
      expiresAt: now + 3600_000,
    })
    .run();

  db.insert(courses)
    .values({ id: 'c1', code: 'CS101', title: 'CS', professorId: 'prof-1' })
    .run();

  db.insert(exams)
    .values({
      id: 'e1',
      courseId: 'c1',
      title: 'Exam',
      status: 'ACTIVE',
      startsAt: now - 1000,
      endsAt: now + 3600_000,
      durationMin: 60,
      policyJson: JSON.stringify(examPolicy),
      createdAt: now,
    })
    .run();

  db.insert(attempts)
    .values({
      id: 'att-1',
      examId: 'e1',
      studentId: 'stu-1',
      status: 'GRADING',
      activeSessionId: 'sess-1',
      questionOrderSeed: 'seed',
      consentAcceptedAt: now,
      consentVersion: 'v1',
      consentIpHash: 'ip',
      accommodationJson: JSON.stringify(accommodations),
    })
    .run();

  let seq = 1;
  const addEvent = (opts: {
    eventType: string;
    severity: 'HARD' | 'SOFT' | 'INFO';
    durationMs?: number;
    isCorrelatedArtifact?: boolean;
    source?: 'CLIENT' | 'SERVER';
  }) => {
    db.insert(violationEvents)
      .values({
        id: crypto.randomUUID(),
        attemptId: 'att-1',
        seq: seq++,
        source: opts.source ?? 'CLIENT',
        eventType: opts.eventType,
        severity: opts.severity,
        clientStartTs: now,
        clientEndTs: now + (opts.durationMs ?? 0),
        serverReceivedAt: now,
        durationMs: opts.durationMs ?? 0,
        peakConfidence: 0.9,
        rawMetricsJson: '{}',
        isCorrelatedArtifact: opts.isCorrelatedArtifact ?? false,
      })
      .run();
  };

  const evaluate = createTriageEvaluator({ db });
  return { sqlite, addEvent, evaluate };
}

describe('triageEvaluator (ruleVersion v1.0 — 16 edge cases)', () => {
  it('1. returns GREEN when zero violation events exist', () => {
    const { sqlite, evaluate } = createDbWithAttempt();
    try {
      const res = evaluate('att-1');
      expect(res.triageBucket).toBe('GREEN');
      expect(res.ruleVersion).toBe('v1.0');
    } finally {
      sqlite.close();
    }
  });

  it('2. returns GREEN when only INFO events exist (e.g., accidental <3s Esc fullscreen exit)', () => {
    const { sqlite, addEvent, evaluate } = createDbWithAttempt();
    try {
      addEvent({ eventType: 'fullscreen_exit', severity: 'INFO', durationMs: 1200 });
      addEvent({ eventType: 'audio_device_recovered', severity: 'INFO' });
      addEvent({ eventType: 'worker_crashed_recovered', severity: 'INFO' });
      expect(evaluate('att-1').triageBucket).toBe('GREEN');
    } finally {
      sqlite.close();
    }
  });

  it('3. returns GREEN for 1-2 isolated head_away SOFT events', () => {
    const { sqlite, addEvent, evaluate } = createDbWithAttempt();
    try {
      addEvent({ eventType: 'head_away', severity: 'SOFT', durationMs: 5000 });
      addEvent({ eventType: 'head_away', severity: 'SOFT', durationMs: 4500 });
      expect(evaluate('att-1').triageBucket).toBe('GREEN');
    } finally {
      sqlite.close();
    }
  });

  it('4. returns AMBER for >= 3 sustained SOFT events', () => {
    const { sqlite, addEvent, evaluate } = createDbWithAttempt();
    try {
      addEvent({ eventType: 'head_away', severity: 'SOFT', durationMs: 5000 });
      addEvent({ eventType: 'head_away', severity: 'SOFT', durationMs: 4500 });
      addEvent({ eventType: 'audio_visual_speech', severity: 'SOFT', durationMs: 3500 });
      expect(evaluate('att-1').triageBucket).toBe('AMBER');
    } finally {
      sqlite.close();
    }
  });

  it('5. exempts head_away when relaxGaze accommodation is enabled', () => {
    const { sqlite, addEvent, evaluate } = createDbWithAttempt({ relaxGaze: true });
    try {
      for (let i = 0; i < 5; i++) {
        addEvent({ eventType: 'head_away', severity: 'SOFT', durationMs: 6000 });
      }
      const res = evaluate('att-1');
      expect(res.triageBucket).toBe('GREEN');
      expect(res.riskSummary.exemptedCount).toBe(5);
    } finally {
      sqlite.close();
    }
  });

  it('6. exempts audio_visual_speech when relaxLipAudio accommodation is enabled', () => {
    const { sqlite, addEvent, evaluate } = createDbWithAttempt({ relaxLipAudio: true });
    try {
      for (let i = 0; i < 4; i++) {
        addEvent({ eventType: 'audio_visual_speech', severity: 'SOFT', durationMs: 4000 });
      }
      expect(evaluate('att-1').triageBucket).toBe('GREEN');
    } finally {
      sqlite.close();
    }
  });

  it('7. exempts brief <3s tab_blur under allowScreenReaderBlur but flags >=3s blur', () => {
    const { sqlite, addEvent, evaluate } = createDbWithAttempt({ allowScreenReaderBlur: true });
    try {
      addEvent({ eventType: 'tab_blur', severity: 'SOFT', durationMs: 1500 });
      addEvent({ eventType: 'tab_blur', severity: 'SOFT', durationMs: 2500 });
      expect(evaluate('att-1').triageBucket).toBe('GREEN');

      addEvent({ eventType: 'tab_blur', severity: 'SOFT', durationMs: 5000 });
      expect(evaluate('att-1').triageBucket).toBe('AMBER');
    } finally {
      sqlite.close();
    }
  });

  it('8. classifies 1-2 tab_blur/fullscreen_exit as AMBER and >= 3 as RED', () => {
    const { sqlite, addEvent, evaluate } = createDbWithAttempt();
    try {
      addEvent({ eventType: 'tab_blur', severity: 'SOFT', durationMs: 4000 });
      addEvent({ eventType: 'fullscreen_exit', severity: 'SOFT', durationMs: 5000 });
      expect(evaluate('att-1').triageBucket).toBe('AMBER');

      addEvent({ eventType: 'tab_blur', severity: 'SOFT', durationMs: 4000 });
      expect(evaluate('att-1').triageBucket).toBe('RED');
    } finally {
      sqlite.close();
    }
  });

  it('9. classifies 1 external_code_paste (even when tagged HARD per Section 6.2) as AMBER and >= 2 as RED', () => {
    const { sqlite, addEvent, evaluate } = createDbWithAttempt();
    try {
      addEvent({ eventType: 'external_code_paste', severity: 'HARD' });
      expect(evaluate('att-1').triageBucket).toBe('AMBER');

      addEvent({ eventType: 'external_code_paste', severity: 'HARD' });
      expect(evaluate('att-1').triageBucket).toBe('RED');
    } finally {
      sqlite.close();
    }
  });

  it('10. classifies 3-band ERP matching: erp_low_confidence_match -> AMBER, erp_enrollment_mismatch -> RED', () => {
    const h1 = createDbWithAttempt();
    try {
      h1.addEvent({ eventType: 'erp_low_confidence_match', severity: 'SOFT', source: 'SERVER' });
      expect(h1.evaluate('att-1').triageBucket).toBe('AMBER');
    } finally {
      h1.sqlite.close();
    }

    const h2 = createDbWithAttempt();
    try {
      h2.addEvent({ eventType: 'erp_enrollment_mismatch', severity: 'HARD', source: 'SERVER' });
      expect(h2.evaluate('att-1').triageBucket).toBe('RED');
    } finally {
      h2.sqlite.close();
    }
  });

  it('11. classifies solo liveness_luminance_low_delta as AMBER, but corroborated with static_or_looped_video as RED', () => {
    const { sqlite, addEvent, evaluate } = createDbWithAttempt();
    try {
      addEvent({ eventType: 'liveness_luminance_low_delta', severity: 'SOFT', source: 'SERVER' });
      expect(evaluate('att-1').triageBucket).toBe('AMBER');

      addEvent({ eventType: 'static_or_looped_video', severity: 'HARD' });
      expect(evaluate('att-1').triageBucket).toBe('RED');
    } finally {
      sqlite.close();
    }
  });

  it('12. classifies multi_monitor_detected and virtual_camera_suspected as AMBER (never solo RED)', () => {
    const { sqlite, addEvent, evaluate } = createDbWithAttempt();
    try {
      addEvent({ eventType: 'multi_monitor_detected', severity: 'SOFT' });
      addEvent({ eventType: 'virtual_camera_suspected', severity: 'SOFT' });
      expect(evaluate('att-1').triageBucket).toBe('AMBER');
    } finally {
      sqlite.close();
    }
  });

  it('13. classifies network_drop <= 30s as GREEN and > 30s as AMBER', () => {
    const { sqlite, addEvent, evaluate } = createDbWithAttempt();
    try {
      addEvent({ eventType: 'network_drop', severity: 'SOFT', durationMs: 20_000 });
      expect(evaluate('att-1').triageBucket).toBe('GREEN');

      addEvent({ eventType: 'network_drop', severity: 'SOFT', durationMs: 15_000 });
      expect(evaluate('att-1').triageBucket).toBe('AMBER');
    } finally {
      sqlite.close();
    }
  });

  it('14. escalates face_missing >= 20s or >= 3 times to RED', () => {
    const h1 = createDbWithAttempt();
    try {
      h1.addEvent({ eventType: 'face_missing', severity: 'SOFT', durationMs: 21_000 });
      expect(h1.evaluate('att-1').triageBucket).toBe('RED');
    } finally {
      h1.sqlite.close();
    }

    const h2 = createDbWithAttempt();
    try {
      h2.addEvent({ eventType: 'face_missing', severity: 'SOFT', durationMs: 9_000 });
      h2.addEvent({ eventType: 'face_missing', severity: 'SOFT', durationMs: 9_000 });
      h2.addEvent({ eventType: 'face_missing', severity: 'SOFT', durationMs: 9_000 });
      expect(h2.evaluate('att-1').triageBucket).toBe('RED');
    } finally {
      h2.sqlite.close();
    }
  });

  it('15. ignores isCorrelatedArtifact=true events (cohort dampener protection)', () => {
    const { sqlite, addEvent, evaluate } = createDbWithAttempt();
    try {
      addEvent({
        eventType: 'network_drop',
        severity: 'SOFT',
        durationMs: 45_000,
        isCorrelatedArtifact: true,
      });
      addEvent({
        eventType: 'server_spot_check_fail',
        severity: 'HARD',
        source: 'SERVER',
        isCorrelatedArtifact: true,
      });
      const res = evaluate('att-1');
      expect(res.triageBucket).toBe('GREEN');
      expect(res.riskSummary.dampenedCount).toBe(2);
    } finally {
      sqlite.close();
    }
  });

  it('16. escalates server_spot_check_fail / multi_face / worker_or_camera_tamper HARD events directly to RED', () => {
    const { sqlite, addEvent, evaluate } = createDbWithAttempt();
    try {
      addEvent({ eventType: 'server_spot_check_fail', severity: 'HARD', source: 'SERVER' });
      expect(evaluate('att-1').triageBucket).toBe('RED');
    } finally {
      sqlite.close();
    }
  });

  it('17. prevents client-supplied INFO severity from bypassing external_code_paste count triage', () => {
    const { sqlite, addEvent, evaluate } = createDbWithAttempt();
    try {
      addEvent({ eventType: 'external_code_paste', severity: 'INFO' });
      expect(evaluate('att-1').triageBucket).toBe('AMBER');

      addEvent({ eventType: 'external_code_paste', severity: 'INFO' });
      expect(evaluate('att-1').triageBucket).toBe('RED');
    } finally {
      sqlite.close();
    }
  });

  it('18. handles prototype-named event types (constructor, __proto__) safely as numeric counts', () => {
    const { sqlite, addEvent, evaluate } = createDbWithAttempt();
    try {
      addEvent({ eventType: 'constructor', severity: 'INFO' });
      addEvent({ eventType: '__proto__', severity: 'INFO' });
      const res = evaluate('att-1');
      const counts = res.riskSummary.eventTypeCounts as Record<string, number>;
      expect(counts['constructor']).toBe(1);
      expect(counts['__proto__']).toBe(1);
      const serialized = JSON.parse(JSON.stringify(res.riskSummary)) as {
        eventTypeCounts: Record<string, number>;
      };
      expect(serialized.eventTypeCounts['constructor']).toBe(1);
    } finally {
      sqlite.close();
    }
  });

  it('19. suppresses multi_monitor_detected to GREEN when exam policy has ignoreExternalDisplayForDemo: true', () => {
    const hDemo = createDbWithAttempt({}, { ignoreExternalDisplayForDemo: true });
    try {
      hDemo.addEvent({ eventType: 'multi_monitor_detected', severity: 'SOFT' });
      const res = hDemo.evaluate('att-1');
      expect(res.triageBucket).toBe('GREEN');
      expect(res.riskSummary.exemptedCount).toBe(1);
    } finally {
      hDemo.sqlite.close();
    }

    const hProd = createDbWithAttempt({}, { ignoreExternalDisplayForDemo: false });
    try {
      hProd.addEvent({ eventType: 'multi_monitor_detected', severity: 'SOFT' });
      const res = hProd.evaluate('att-1');
      expect(res.triageBucket).toBe('AMBER');
      expect(res.riskSummary.exemptedCount).toBe(0);
    } finally {
      hProd.sqlite.close();
    }
  });

  it('20. keeps context-only events (network_drop, multi_monitor_detected, virtual_camera_suspected) below HARD/RED', () => {
    const hNet = createDbWithAttempt();
    try {
      hNet.addEvent({ eventType: 'network_drop', severity: 'HARD', durationMs: 1_000 });
      expect(hNet.evaluate('att-1').triageBucket).toBe('GREEN');
    } finally {
      hNet.sqlite.close();
    }

    const hMon = createDbWithAttempt();
    try {
      hMon.addEvent({ eventType: 'multi_monitor_detected', severity: 'HARD', durationMs: 1_000 });
      expect(hMon.evaluate('att-1').triageBucket).toBe('AMBER');
    } finally {
      hMon.sqlite.close();
    }

    const hCam = createDbWithAttempt();
    try {
      hCam.addEvent({ eventType: 'virtual_camera_suspected', severity: 'HARD', durationMs: 1_000 });
      expect(hCam.evaluate('att-1').triageBucket).toBe('AMBER');
    } finally {
      hCam.sqlite.close();
    }
  });
});
