import crypto from 'node:crypto';
import { hash } from '@node-rs/argon2';
import type { AppDatabase, SqliteConnection } from './index.js';
import { courses, enrollments, exams, questions, users } from './schema.js';

export interface SeedDatabaseOptions {
  db: AppDatabase;
  sqlite?: SqliteConnection;
  nowMs?: number;
  passwordPlain?: string;
  erpPhotoPath?: string;
}

export async function seedDatabase(opts: SeedDatabaseOptions): Promise<void> {
  const { db } = opts;
  const now = opts.nowMs ?? Date.now();
  const passwordPlain = opts.passwordPlain ?? 'Pass@12345';
  const erpPhotoPath = opts.erpPhotoPath ?? './data/fixtures/sample.webp';
  const devPasswordHash = await hash(passwordPlain);

  const insertAll = () => {
    const profId = 'prof-01';
    db.insert(users)
      .values({
        id: profId,
        role: 'PROFESSOR',
        enrollmentNo: 'FAC-001',
        name: 'Dr. A. Mehta',
        email: 'prof@college.edu',
        passwordHash: devPasswordHash,
        dobSource: 'ERP_VERIFIED',
        isAdultVerified: true,
        erpPhotoPath: null,
        erpPhotoSha256: null,
        createdAt: now,
      })
      .onConflictDoNothing()
      .run();

    const course1 = {
      id: 'course-cs301',
      code: 'CS301',
      title: 'Data Structures & Algorithms',
      professorId: profId,
    };
    const course2 = {
      id: 'course-cs302',
      code: 'CS302',
      title: 'Operating Systems',
      professorId: profId,
    };
    db.insert(courses).values([course1, course2]).onConflictDoNothing().run();

    // 15 adult students + 1 under-18 DPDP test account (zero erpEmbeddingJson on users)
    for (let i = 1; i <= 16; i++) {
      const isMinor = i === 16;
      const id = isMinor ? 'stu-minor' : `stu-${String(i).padStart(2, '0')}`;
      db.insert(users)
        .values({
          id,
          role: 'STUDENT',
          enrollmentNo: isMinor ? '2026MINOR01' : `2026CS${String(i).padStart(3, '0')}`,
          name: isMinor ? 'Minor Test Student' : `Student ${String(i).padStart(2, '0')}`,
          email: isMinor ? 'minor@college.edu' : `student${i}@college.edu`,
          passwordHash: devPasswordHash,
          dobSource: 'ERP_VERIFIED',
          isAdultVerified: !isMinor,
          erpPhotoPath,
          erpPhotoSha256: crypto.createHash('sha256').update(id).digest('hex'),
          createdAt: now,
        })
        .onConflictDoNothing()
        .run();

      db.insert(enrollments)
        .values({ courseId: course1.id, studentId: id })
        .onConflictDoNothing()
        .run();
    }

    const examId = 'exam-cs301-mid';
    db.insert(exams)
      .values({
        id: examId,
        courseId: course1.id,
        title: 'CS301 Mid-Semester Practical Exam',
        status: 'ACTIVE',
        startsAt: now - 60 * 60 * 1000,
        endsAt: now + 7 * 24 * 60 * 60 * 1000,
        durationMin: 60,
        accessCodeHash: null,
        requireSeb: false,
        sebConfigKeyHash: null,
        policyJson: JSON.stringify({ ignoreExternalDisplayForDemo: false }),
        createdAt: now,
      })
      .onConflictDoNothing()
      .run();

    db.insert(questions)
      .values([
        {
          id: 'q-mcq-1',
          examId,
          orderIdx: 0,
          type: 'MCQ',
          promptMarkdown: 'What is the time complexity of binary search on a sorted array of length `n`?',
          optionsJson: JSON.stringify([
            { optionId: 'a', text: 'O(n)' },
            { optionId: 'b', text: 'O(log n)' },
            { optionId: 'c', text: 'O(n log n)' },
            { optionId: 'd', text: 'O(1)' },
          ]),
          answerKeyJson: JSON.stringify({ optionId: 'b' }),
          maxMarks: 2,
          timeLimitMs: 3000,
        },
        {
          id: 'q-fill-1',
          examId,
          orderIdx: 1,
          type: 'FILL_BLANK',
          promptMarkdown: 'A stack follows the ____ ordering principle (enter the 4-letter acronym).',
          answerKeyJson: JSON.stringify({ text: 'LIFO' }),
          maxMarks: 2,
          timeLimitMs: 3000,
        },
        {
          id: 'q-word-1',
          examId,
          orderIdx: 2,
          type: 'ONE_WORD',
          promptMarkdown: 'Which data structure is typically used for Breadth-First Search (BFS)?',
          answerKeyJson: JSON.stringify({ text: 'queue' }),
          maxMarks: 2,
          timeLimitMs: 3000,
        },
        {
          id: 'q-code-1',
          examId,
          orderIdx: 3,
          type: 'CODING',
          promptMarkdown: 'Read two integers from stdin (space-separated) and print their sum.',
          starterCode: 'a, b = map(int, input().split())\n# Print their sum\n',
          sampleTestsJson: JSON.stringify([
            {
              id: 's1',
              stdin: '2 3\n',
              expectedStdout: '5',
              comparisonMode: 'EXACT_TRIM',
              timeLimitMs: 2000,
              weight: 1,
            },
          ]),
          hiddenTestsJson: JSON.stringify([
            {
              id: 'h1',
              stdin: '10 20\n',
              expectedStdout: '30',
              comparisonMode: 'EXACT_TRIM',
              timeLimitMs: 3000,
              weight: 1,
            },
            {
              id: 'h2',
              stdin: '-5 12\n',
              expectedStdout: '7',
              comparisonMode: 'EXACT_TRIM',
              timeLimitMs: 3000,
              weight: 1,
            },
          ]),
          language: 'python',
          maxMarks: 10,
          timeLimitMs: 3000,
        },
      ])
      .onConflictDoNothing()
      .run();
  };

  if (opts.sqlite) {
    opts.sqlite.transaction(insertAll).immediate();
  } else {
    insertAll();
  }
}
