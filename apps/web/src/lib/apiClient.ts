import {
  AuthUserSchema,
  CourseSummarySchema,
  ExamSummarySchema,
  type AuthUser,
  type CourseSummary,
  type ExamSummary,
} from '@proctor/shared';
import { z } from 'zod';

/**
 * FROZEN FRONTEND API CLIENT (owned by Yug).
 * - Always calls same-origin `/api/*` (never hardcodes localhost:3001).
 * - Always attaches `X-Requested-With: ProctoringClient` and `credentials: 'include'`.
 * - Supports `VITE_USE_MOCK_API=true` for independent frontend dev across 5 cities.
 */

const USE_MOCK_API = import.meta.env.VITE_USE_MOCK_API === 'true';

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

export async function apiRequest<T>(
  path: string,
  options: RequestInit = {},
  responseSchema?: z.ZodType<T>,
): Promise<T> {
  if (!path.startsWith('/api/')) {
    throw new Error(`Same-origin violation: API path must start with /api/, got "${path}"`);
  }

  if (USE_MOCK_API) {
    const mockData = await handleMockRequest(path, options);
    return responseSchema ? responseSchema.parse(mockData) : (mockData as T);
  }

  const headers = new Headers(options.headers);
  headers.set('X-Requested-With', 'ProctoringClient');
  if (options.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const res = await fetch(path, {
    ...options,
    headers,
    credentials: 'include',
  });

  if (!res.ok) {
    let code = 'HTTP_ERROR';
    let msg = res.statusText || 'Request failed';
    try {
      const errBody = (await res.json()) as { error?: string; message?: string };
      if (errBody.error) code = errBody.error;
      if (errBody.message) msg = errBody.message;
    } catch {
      // keep default status text
    }
    throw new ApiError(res.status, code, msg);
  }

  const data = (await res.json()) as unknown;
  return responseSchema ? responseSchema.parse(data) : (data as T);
}

async function handleMockRequest(path: string, _options: RequestInit): Promise<unknown> {
  if (path === '/api/health') {
    return { ok: true, service: 'mock-api', timestamp: Date.now() };
  }
  if (path === '/api/auth/me') {
    return AuthUserSchema.parse({
      id: 'stu-01',
      role: 'STUDENT',
      enrollmentNo: '2026CS001',
      name: 'Demo Student (Mock)',
      isAdultVerified: true,
    } satisfies AuthUser);
  }
  if (path === '/api/erp/courses') {
    return z.array(CourseSummarySchema).parse([
      { id: 'course-cs301', code: 'CS301', title: 'Data Structures & Algorithms' },
      { id: 'course-cs302', code: 'CS302', title: 'Operating Systems' },
    ] satisfies CourseSummary[]);
  }
  if (path.startsWith('/api/erp/courses/') && path.endsWith('/exams')) {
    const now = Date.now();
    return z.array(ExamSummarySchema).parse([
      {
        id: 'exam-cs301-mid',
        courseId: 'course-cs301',
        title: 'CS301 Mid-Semester Practical Exam',
        status: 'ACTIVE',
        startsAt: now - 3_600_000,
        endsAt: now + 86_400_000,
        durationMin: 60,
        requireSeb: false,
        requiresAccessCode: false,
      },
    ] satisfies ExamSummary[]);
  }
  throw new ApiError(501, 'MOCK_NOT_IMPLEMENTED', `No mock stub defined for ${path}`);
}
