# Part-1 Prototype: Security-Hardened, Fully Fledged Implementation Plan

* **Team (5 Members):** Backend — Gohel Yug (Tech Lead), Nisharg Panchal, Mitansh | Frontend — Samiya, Karan
* **Date:** 2026-12-26 (Hardened Rev 4 — Final Pre-Code Freeze)
* **Target Budget:** `$0` (Self-Hostable / Zero Recurring Vendor Fees)
* **Target Codebase Size:** ~8,000 – 12,500 lines of hand-written TypeScript/TSX/CSS/Python (excluding `node_modules`, lockfiles, and ML model weights)

| Package / Module | Estimated Hand-Written LOC |
| :--- | :--- |
| `packages/shared` (Zod schemas, `SCORING_CONFIG_V1`, Euler/Umeyama math, canonical JSON, error codes) | 600 – 900 |
| `apps/api` (Fastify API, Drizzle 13-table SQLite WAL schema, Auth/RBAC/CSRF/SEB, YuNet 12-tensor decoder + SFace server verifier, hardened Docker grader queue, AES-256-GCM evidence store, triage & per-attempt audit chain) | 2,800 – 4,200 |
| `apps/web` (Mock ERP, DPDP consent, pre-flight check, Exam UI + local Monaco, Vision/Silero-VAD/Anti-Cheat workers, Professor 95/5 Triage + 15-Second Evidence Card + Student Appeal) | 3,300 – 5,200 |
| `bench/` + `tests/security/` + `tests/integration/` (60-clip multi-volunteer ML benchmark + 18-case automated security test suite + un-mocked E2E vertical slice) | 1,300 – 2,200 |
| **Total Hand-Written Prototype Code** | **~8,000 – 12,500 LOC** |

> **Final Hosting & Deployment Target (Self-Hosted on Yug's Device — Never Vercel/Serverless):** Because `apps/api` requires native `docker run` (`proctor-py-grader:1.0`), persistent SQLite WAL disk storage, encrypted WebP files, and background timers, **do not host on Vercel or stateless serverless platforms**. Run Fastify + SQLite WAL + Docker directly on Yug's device behind **Caddy** (serving `apps/web/dist` and proxying `/api/*` on **one single HTTPS origin**):
> * **Campus LAN / Live Pitch (`$0`):** `mkcert` + Caddy on Yug's device (student browser on a 2nd laptop for zero-OOM demos).
> * **Remote Public HTTPS URL (`$0`):** One single `cloudflared` tunnel pointing at Caddy (zero port forwarding, same-origin `/api/*` and `SameSite=Lax` cookies preserved).
> * **Single-Machine 8 GB Windows Tip:** Cap WSL2 via `%USERPROFILE%\.wslconfig` (`memory=1GB`, `processors=2`) before starting Docker Desktop.

---

## 1. Security & Engineering Gap Audit (What This Plan Fixes)

This blueprint closes **15 security, ML, and architectural gaps** identified across the initial draft and subsequent technical audit:

| ID | Severity | Vulnerability / Gap Fixed | Concrete Resolution in This Plan |
| :--- | :--- | :--- | :--- |
| **SEC-01** | **CRITICAL** | Hidden coding test cases ran in client code, enabling DevTools test leaks and 100% score forgery. | Hidden tests never leave the server; `POST /submit` grades code via an isolated, non-privileged server `DockerEphemeralRunner` behind a bounded concurrency queue. |
| **SEC-02** | **CRITICAL** | Untrusted student Python in a same-origin browser sandbox (e.g., Pyodide) can access session cookies/`IndexedDB` via `import js; js.fetch()`, while dual Python engines (Pyodide + Docker) double engineering effort and consume ~400 MB browser RAM. | **Dropped Pyodide from Part-1.** Both interactive sample runs (`POST /api/attempts/:id/run-sample`) and authoritative hidden-test grading (`POST /api/attempts/:id/submit`) execute strictly server-side in `DockerEphemeralRunner` (zero client Python attack surface, zero runtime mismatch). Dedicated-origin Pyodide offload is scoped strictly to Part-2 horizontal scaling. |
| **SEC-03** | **CRITICAL** | Enrollment scan was never compared against `users.erpPhotoPath`, letting a proxy pass mid-exam checks; conversely, persisting permanent `users.erpEmbeddingJson` violated biometric minimization, and a single `0.363` cutoff risks high false rejects on old ID photos. | Server computes the ERP photo embedding **on-the-fly** during enrollment via **YuNet + SFace** (`onnxruntime-node`; zero permanent biometric templates stored in `users`) and uses a **3-band policy**: `>= 0.36` Verified; `0.25–0.359` -> `AMBER` `erp_low_confidence_match` (visual check); `< 0.25` after 2 retries -> mandatory `erp_enrollment_mismatch` (`HARD`, P1). |
| **SEC-04** | **CRITICAL** | Face-count, identity, and liveness logic ran only in student JS; trusting client-reported `meanLuma` lets attackers disable luminance liveness by sending `meanLuma: 200`. | Server issues **2–3 randomized spot-checks** per exam (`POST /spot-check`), computes authoritative `serverFaceCount` + `serverCosineEnroll` (`>= 0.40` against same-session enrollment, logging `serverCosineErp` as metadata), computes **`serverMeanLuma` server-side** from the decoded enrollment WebP, and verifies before/during tint frame pairs (`~300 ms` apart, `4s` deadline). |
| **SEC-05** | **HIGH** | Missing password KDF, login rate limits, CSRF defense, single-session device lock, RBAC/IDOR ownership guards, exam-window checks, and double-submit CAS protection. | `@node-rs/argon2` KDF, 5/min login rate limit, exact `Origin` + `X-Requested-With` CSRF (+ scoped HMAC `beaconToken` on `/beacon-flush`), `activeSessionId` lock, explicit `preHandler` ownership guards, and atomic SQLite CAS `IN_PROGRESS -> GRADING` that also upserts any final inline answers. |
| **SEC-06** | **HIGH** | Missing heartbeat nonces, clock-skew clamping, event-flood caps, WebP magic-byte verification, at-rest evidence encryption, and immutable audit logs. | Rolling 2-nonce heartbeat challenge, timestamp clamping, max 25 events/heartbeat (`<= 500`/attempt), `RIFF....WEBP` magic-byte check, UUID filenames, AES-256-GCM encryption (`keyVersion`, `ivHex`, `authTagHex`), SHA-256 file hashes, and **per-attempt** canonical SHA-256 hash-chained `audit_actions`. |
| **SEC-07** | **HIGH** | Missing multi-monitor, automation, virtual-cam, mid-exam camera swap, drag-and-drop paste, synthetic keystroke, watermark-removal, and optional SEB enforcement checks. | Added `screen.isExtended` (Chromium), `navigator.webdriver`, virtual-cam & `deviceId`-switch detection, `dragstart`/`drop` blocking, `isTrusted` keystroke checks (exempting Undo/Redo/Format), `MutationObserver`-guarded forensic watermark, print blocking, and optional canonical SEB header middleware. |
| **SEC-08** | **HIGH** | Unpersisted consent, missing ERP-verified `>18` enforcement (India DPDP Rules, Nov 2025), no actual TTL purge cron, no `legalHold`, and no student appeal flow. | Persisted consent ledger, read-only ERP DOB `isAdultVerified` gate (DPDP Rule 10), hourly TTL cron purging `attempts.enrollmentEmbeddingJson` (24h) & snapshots (30d unless `legalHold = true`) while retaining non-biometric `audit_actions` `>= 1 year` (DPDP Rule 8), zero permanent embeddings in `users`, plus student appeal flow. |
| **SEC-09** | **HIGH** | Passing `expectedStdout` / test weights into the Docker container exposes answers inside the same UID (`65534`) trust boundary as student code; shared `/tmp` and static `--ulimit cpu=12:12` let one crashing/TLE test break partial credit. | Container receives **only** `{ sourceCode, inputs: [{ id, stdin, timeLimitMs }] }` (never `expectedStdout` or weights). Each test runs in an isolated `/tmp/run_<id>` dir with read-only `0444` `solution.py`, `start_new_session=True`, `os.killpg` cleanup, and dynamic `--ulimit cpu`. All comparison and weighted scoring run in trusted Node.js (`apps/api`). |
| **SEC-10** | **MEDIUM-HIGH** | Missing CSP, Helmet, strict CORS, Markdown XSS sanitization, CSV formula escaping, and cross-origin `:5173` vs `:3001` calls breaking `sendBeacon`, `SameSite=Lax` tunnels, and SEB URL hashing. | Strict same-origin `/api/*` proxying everywhere (Vite `server.proxy` in dev; Caddy/Nginx in LAN/`cloudflared`/prod), CSP `connect-src 'self'` + `frame-src 'none'`, `@fastify/helmet`, DOMPurify / HTML-disabled Markdown, and `'` prefixing on CSV cells matching `/^[=+\-@\t\r]/`. |
| **ENG-01** | **CRITICAL** | Euler sign formula was transposed (`-R[2][1]` instead of `-R[1][2]`), iris landmarks (`468`/`473`) shift with gaze and corrupt Umeyama alignment, left/right landmark order was ambiguous, and raw YuNet 12-tensor decoding + end-to-end cross-pipeline parity were unspecified. | Fixed intrinsic `R_y * R_x * R_z` Euler extraction with synthetic 3D matrix unit tests, switched primary Umeyama anchors to orbital eye-corner midpoints (`33/133`, `362/263`) with `eye0.x < eye1.x` invariant, documented full YuNet 12-tensor decoding + NMS, and upgraded Phase 0 parity test to raw-frame end-to-end cross-pipeline matching (`|cosWeb - cosNode| < 0.03`). |
| **ENG-02** | **HIGH** | 60-second in-memory heartbeat write-behind buffer risks `SQLITE_CONSTRAINT_FOREIGNKEY` errors on immediate evidence uploads and `lastAcceptedSeq` desync on `F5` reload over SQLite WAL. | **Deleted the 60s RAM write-behind buffer.** Persist heartbeat `violation_events` synchronously in a single `better-sqlite3` WAL transaction per `POST /heartbeat` (`< 0.5 ms`); keep only the rolling 2-nonce cache and 10s cohort-correlation ring in RAM. |
| **ENG-03** | **HIGH** | Second MediaPipe Audio WASM runtime (`yamnet.tflite`) bloats browser RAM and contradicts Section 6.2 thresholds; `@monaco-editor/react` defaults to jsDelivr CDN (broken under `COEP`/offline). | Replaced YAMNet with **Silero VAD (`silero_vad.onnx`, MIT, ~2.2 MB)** inside the existing `onnxruntime-web` WASM runtime with one unified threshold specification; bundled `monaco-editor` locally via Vite workers. |
| **ENG-04** | **MEDIUM-HIGH** | Missing `FINALIZED` bulk-publish endpoint, `POST /submit` auto-save race, Monaco `Ctrl+Z`/Format paste false positives, fragile popup `window.open` launch, and exact dHash period failing under WebRTC jitter. | Added `POST /api/professor/exams/:id/finalize`, inline final `answers` upsert in `POST /submit`, Monaco `isUndoing`/`isRedoing` + `onDidPaste` guards, same-tab full-viewport `/exam/:examId` SPA route, and sequence-autocorrelation dHash loop detection (`>= 5` frames, mean Hamming `<= 3`). |
| **ENG-05** | **MEDIUM** | `N = 15` honest clips cannot statistically prove `< 5%` False-Red Rate (95% Wilson upper bound is ~20%); missing automated security QA. | Expanded Phase 8 ML benchmark to `>= 60` clips across `>= 6` diverse volunteers (with a 30-clip CI subset and honest 95% Wilson CIs) alongside an **18-case automated security test suite** (`tests/security/`). |

---

## 2. Locked `$0` Tech Stack & Verified Package Ranges

Use `pnpm add` in Phase 0 and let **`pnpm-lock.yaml`** be the exact version pin source (verified ranges as of Dec 2026):

* **Runtime & Tooling:** Node.js `>= 20`, `pnpm` workspaces, strict TypeScript (`strict: true`).
* **Backend (`apps/api`):**
  * `fastify@^5.12.8`, `@fastify/helmet`, `@fastify/rate-limit`, `@fastify/cookie`, `@fastify/cors`
  * `drizzle-orm@^0.45.4`, `better-sqlite3@^13.2.0` (local WAL prototype; schema portable to PostgreSQL)
  * `@node-rs/argon2` (prebuilt Rust NAPI-RS binaries for Windows/Linux/macOS; zero `node-gyp` build issues; fallback `crypto.scrypt`)
  * `onnxruntime-node`, `sharp` (fast WebP/JPEG decode to raw pixels for YuNet + SFace), `zod`
* **Frontend (`apps/web`, dev origin `http://localhost:5173`):**
  * React + Vite + Tailwind CSS + **Lucide React** (vector icons only; zero emojis in UI controls)
  * Local Vite-bundled `monaco-editor` (`@monaco-editor/react` configured via `loader.config({ monaco })` — zero CDN fetches)
  * `@mediapipe/tasks-vision@^1.5.0`, `onnxruntime-web@^1.31.1`, `dompurify`
* **Pinned Self-Hosted ML Artifacts (stored in `apps/web/public/ml/` and `apps/api/models/`, verified by SHA-256):**
  1. `face_landmarker.task` (MediaPipe float16, Apache-2.0) — client mesh, blendshapes, and 4×4 pose matrix.
  2. `face_recognition_sface_2021dec_int8.onnx` (OpenCV Zoo, Apache-2.0, **9.9 MB**, `1×3×112×112` NCHW BGR input, `1×128` embedding output) — shared by client and server.
  3. `face_detection_yunet_2023mar.onnx` (OpenCV Zoo, MIT weights — note WIDER FACE training dataset caveat for institutional review, **~340 KB**, `1×3×640×640` BGR `[0,255]` input, 12 raw multi-scale output tensors) — server-side face detection, alignment, and authoritative `serverFaceCount`.
  4. `silero_vad.onnx` (Silero VAD v5/v6, MIT, **~2.2 MB**, `16 kHz` mono float32 `[1, 512]` 32 ms chunks + LSTM state `[2, 1, 128]`) — client-side speech vs. fan/keyboard/hostel noise VAD running inside the **existing `onnxruntime-web` WASM runtime**.

### UI Design System: Editorial / Academic Neubrutalism
* **Surfaces & Borders:** Warm paper off-white background (`#F7F5F0`) with crisp `#FFFFFF` cards, `2px solid #111827` borders, and subtle hard offset shadows (`3px 3px 0 #111827`, shifting down on button press) to eliminate multi-hour exam eye strain while keeping dashboards scannable on projectors.
* **Typography:** `Space Grotesk` (or `Inter`) for geometric headings and body copy; `JetBrains Mono` for code, exam timers, enrollment numbers, and telemetry timestamps.
* **Semantic Accents Only (WCAG Contrast):** Primary actions in deep cobalt (`#2563EB` with `#FFFFFF` text) or muted amber (`#FACC15` with `#111827` text); bordered triage badges strictly in **Green (`#22C55E`)**, **Amber (`#F59E0B`)**, and **Red (`#EF4444`)** with `#111827` ink and borders; dark slate Monaco coding pane (`#0F172A`) framed by `2px solid #111827`.
* **Iconography & Viewport:** Uniform-stroke **Lucide React** vector icons inside crisp bordered badges (zero UI emojis). Exam workspace uses a `100dvh` flexbox shell with a collapsible question drawer verified at `1280×650` (handling 125%–150% Windows DPI scaling without clipping Run/Submit buttons).

### Strict Same-Origin Proxy & HTTP Security Headers

* **Mandatory Same-Origin Routing (Dev, LAN, `cloudflared`, Prod):**
  * **Never** call `http://localhost:3001` directly from the browser. Proxy `/api/*` same-origin through **Vite `server.proxy`** in dev and through a **single Caddy/Nginx reverse proxy** in multi-laptop LAN, `cloudflared` tunnels, or production.
  * This eliminates CORS `OPTIONS` preflights on `navigator.sendBeacon`, prevents `SameSite=Lax` cookies from silently failing across `trycloudflare.com` (Public Suffix List), guarantees deterministic URL reconstruction for SEB `ConfigKeyHash`, and prevents `COEP: require-corp` from blocking decrypted Evidence Card `<img>` streams.
* **Main Exam App Headers (`http://localhost:5173` / `https://exam.<domain>`):**
  * `Cross-Origin-Opener-Policy: same-origin`
  * `Cross-Origin-Embedder-Policy: require-corp`
  * `X-Content-Type-Options: nosniff`
  * `Referrer-Policy: strict-origin-when-cross-origin`
  * `Permissions-Policy: camera=(self), microphone=(self), fullscreen=(self)`
  * `Content-Security-Policy`:
    ```text
    default-src 'self';
    script-src 'self' 'wasm-unsafe-eval';
    worker-src 'self' blob:;
    frame-src 'none';
    img-src 'self' blob: data:;
    connect-src 'self';
    style-src 'self' 'unsafe-inline';
    object-src 'none';
    base-uri 'self';
    frame-ancestors 'none';
    ```
* **Multi-Laptop LAN HTTPS Rule:** Chrome/Edge block `getUserMedia`, `COOP/COEP`, `SharedArrayBuffer`, and `screen.isExtended` on plain `http://192.168.x.x` LAN IPs (insecure context). For 2-laptop campus Wi-Fi demos, front Laptop B's Vite/Fastify endpoints with local HTTPS via `mkcert` + Caddy (or a single `cloudflared` HTTPS tunnel serving both frontend static build and `/api/*` on one hostname).
* **Evidence Stream Headers:** `/api/professor/evidence/:assetId` emits `Content-Type: image/webp`, `Cross-Origin-Resource-Policy: same-origin`, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store`.

---

## 3. Complete Database Schema (13 Tables + SQLite WAL Pragmas)

Execute immediately upon opening `better-sqlite3`:
```sql
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;
PRAGMA foreign_keys = ON;
```

1. **`users`**
   `id (PK)`, `role ('STUDENT' | 'PROFESSOR' | 'ADMIN')`, `enrollmentNo (UNIQUE)`, `name`, `email (UNIQUE)`, `passwordHash` (Argon2id PHC string), `dobSource ('ERP_VERIFIED' | 'UNVERIFIED')`, `isAdultVerified (bool)`, `erpPhotoPath`, `erpPhotoSha256`, `createdAt`. *(Zero permanent biometric embeddings stored in `users`; ERP photo embedding is computed on-the-fly during enrollment.)*
2. **`sessions`**
   `id (PK UUID)`, `userId (FK -> users.id)`, `tokenHash (UNIQUE SHA-256)`, `ipPrefix`, `userAgentHash`, `createdAt`, `expiresAt`, `revokedAt (nullable)`.
3. **`courses`**
   `id (PK)`, `code (UNIQUE)`, `title`, `professorId (FK -> users.id)`.
4. **`enrollments`**
   `courseId (FK -> courses.id)`, `studentId (FK -> users.id)`, `PRIMARY KEY (courseId, studentId)`.
5. **`exams`**
   `id (PK)`, `courseId (FK -> courses.id)`, `title`, `status ('DRAFT' | 'PUBLISHED' | 'ACTIVE' | 'CLOSED')`, `startsAt`, `endsAt`, `durationMin`, `accessCodeHash (nullable)`, `requireSeb (bool)`, `sebConfigKeyHash (64-char lowercase hex | null)`, `policyJson`, `createdAt`.
6. **`questions`**
   `id (PK)`, `examId (FK -> exams.id)`, `orderIdx`, `type ('MCQ' | 'FILL_BLANK' | 'ONE_WORD' | 'CODING')`, `promptMarkdown`, `optionsJson` (`[{ optionId, text }]`), `answerKeyJson` (**strictly server-only**), `starterCode`, `sampleTestsJson` (visible to student), `hiddenTestsJson` (**strictly server-only**), `language ('python')`, `maxMarks`, `timeLimitMs`.
7. **`attempts`**
   `id (PK UUID)`, `examId (FK -> exams.id)`, `studentId (FK -> users.id)`, `UNIQUE(examId, studentId)`, `status ('CONSENTED' | 'IN_PROGRESS' | 'GRADING' | 'GRADED' | 'REVIEWED' | 'FINALIZED')`, `activeSessionId (FK -> sessions.id)`, `beaconSecretHash`, `questionOrderSeed`, `consentAcceptedAt`, `consentVersion`, `consentIpHash`, `startedAt`, `endsAt`, `submittedAt`, `enrollmentPhotoAssetId (FK -> evidence_assets.id)`, `enrollmentEmbeddingJson` (**purged 24h after `FINALIZED`**), `erpMatchCosine`, `serverMeanLuma`, `baselineMetricsJson`, `accommodationJson`, `autoScore`, `finalScore`, `triageBucket ('GREEN' | 'AMBER' | 'RED')`, `riskSummaryJson`, `ruleVersion`, `legalHold (bool DEFAULT false)`, `appealStatus ('NONE' | 'OPEN' | 'RESOLVED')`, `appealNote`.
8. **`attempt_answers`**
   `id (PK)`, `attemptId (FK -> attempts.id)`, `questionId (FK -> questions.id)`, `UNIQUE(attemptId, questionId)`, `responseJson` (stores stable `optionId` for MCQ, strings for blanks/one-word, `sourceCode` for coding), `clientRevision (int)`, `autoScore`, `updatedAt`.
9. **`coding_executions`**
   `id (PK UUID)`, `attemptId (FK -> attempts.id)`, `questionId (FK -> questions.id)`, `kind ('SAMPLE' | 'HIDDEN')`, `sourceCode`, `language`, `status ('QUEUED' | 'RUNNING' | 'DONE' | 'ERROR')`, `passedTests`, `totalTests`, `weightedScore`, `verdict ('AC' | 'WA' | 'TLE' | 'RE' | 'MLE' | 'ERR')`, `runtimeMs`, `stderrTruncated` (capped 2 KB), `executedAt`.
10. **`violation_events`**
    `id (PK)`, `attemptId (FK -> attempts.id)`, `seq (int)`, `UNIQUE(attemptId, seq)`, `source ('CLIENT' | 'SERVER')`, `eventType`, `severity ('HARD' | 'SOFT' | 'INFO')`, `clientStartTs`, `clientEndTs`, `serverReceivedAt`, `durationMs`, `peakConfidence`, `rawMetricsJson`, `isCorrelatedArtifact (bool DEFAULT false)`, `INDEX(attemptId, severity)`.
11. **`spot_checks`**
    `id (PK UUID)`, `attemptId (FK -> attempts.id)`, `nonce (UNIQUE)`, `livenessType ('SILENT_KEYFRAME' | 'SCREEN_LUMINANCE')`, `expectedParamsJson`, `issuedAt`, `deadlineAt`, `respondedAt`, `serverFaceCount`, `serverCosineEnroll`, `serverCosineErp`, `livenessDeltaFace`, `livenessDeltaBg`, `status ('PENDING' | 'PASS' | 'FAIL' | 'MISSED')`, `assetId (FK -> evidence_assets.id)`.
12. **`evidence_assets`**
    `id (PK UUID)`, `attemptId (FK -> attempts.id)`, `eventId (FK -> violation_events.id nullable)`, `kind ('ENROLLMENT' | 'EVENT' | 'SPOT_CHECK')`, `priorityRank (1..6)`, `reason`, `storageKey (UUID)`, `keyVersion ('v1')`, `ivHex`, `authTagHex`, `sha256`, `sizeBytes`, `capturedAt`, `expiresAt` (`capturedAt + 30d`), `purgedAt (nullable)`.
13. **`audit_actions`**
    `id (PK)`, `attemptId (FK -> attempts.id)`, `actorId (FK -> users.id)`, `actionType`, `note`, `marksBefore`, `marksAfter`, `evidenceSha256Json`, `prevHash`, `entryHash`, `createdAt` (**retained `>= 1 year` per DPDP Rule 8**).
    * **Per-Attempt Chain Specification:** Each `attemptId` owns an independent hash chain starting at `GENESIS = sha256("GENESIS:" + attemptId)`. Every row serializes its payload using **canonical sorted-key JSON** (`packages/shared/src/crypto/canonicalJson.ts`) and computes `entryHash = sha256(prevHash + "|" + canonicalPayload)`. All inserts execute inside a strictly synchronous `db.transaction(...).immediate()` helper so parallel requests never race `prevHash`.

---

## 4. Complete API, Auth, RBAC, CSRF & Rate-Limit Contract (28 Routes)

**Global Mutation Invariants:**
* All `POST`/`PUT`/`PATCH`/`DELETE` routes via `fetch` require:
  1. Exact `Origin` header match against the configured `ALLOWED_WEB_ORIGIN` (same origin as the Vite/Caddy proxy).
  2. Custom header `X-Requested-With: ProctoringClient`.
* Exception: `POST /api/attempts/:id/beacon-flush` (invoked same-origin by `navigator.sendBeacon()` on tab unload, which cannot send custom headers) validates exact `Origin` + an HMAC-SHA256 `beaconToken` (scoped to `attemptId + sessionId`, issued when attempt enters `IN_PROGRESS`) inside the JSON payload, and is restricted strictly to idempotent answer auto-save and event append.
* All student routes enforce `requireAuth`, `requireRole('STUDENT')`, and `requireAttemptOwnership` (`attempt.studentId === req.user.id` and `attempt.activeSessionId === req.session.id`).
* All professor routes enforce `requireAuth`, `requireRole('PROFESSOR')`, and `requireCourseOwnership` (`course.professorId === req.user.id`).
* **Image Upload Wire Format (Zero `415` Mismatches):** `/enroll`, `/spot-check`, and `/evidence` use **JSON with base64-encoded WebP strings** (`frameWebpBase64`, or `{ primaryWebpBase64, tintWebpBase64? }` on `/spot-check`), validated by `@proctor/shared` Zod schemas, decoded via `Buffer.from(..., 'base64')`, and enforced at `<= 51_200` raw bytes + `RIFF....WEBP` magic bytes. *(No `@fastify/multipart` dependency needed.)*
* Optional SEB middleware (`requireSebIfEnabled`): when `exam.requireSeb === true`, reconstruct absolute URL (respecting trusted `X-Forwarded-Proto` / `X-Forwarded-Host` only when `TRUST_PROXY=true`), **strip `#fragment`**, **preserve `?query`**, compute `sha256(cleanAbsoluteUrl + exam.sebConfigKeyHash)` as lowercase 64-char hex, and compare against `X-SafeExamBrowser-ConfigKeyHash` using `crypto.timingSafeEqual`.

| Method & Endpoint | Guards | Rate Limit | Behavior & Security Contract |
| :--- | :--- | :--- | :--- |
| `POST /api/auth/login` | Public | 5/min per IP+user | Verifies Argon2id hash; sets `HttpOnly; SameSite=Lax; Path=/` cookie (`Secure` in prod/HTTPS). If student already has an `IN_PROGRESS` attempt bound to another active session, revokes old session and logs `concurrent_session_detected` (`HARD`, P1) (or returns `409 Conflict` per exam policy). |
| `POST /api/auth/logout` | `requireAuth` | 30/min | Marks `sessions.revokedAt = now`; clears cookie. |
| `GET /api/auth/me` | `requireAuth` | 60/min | Returns `{ id, role, enrollmentNo, name, isAdultVerified }` (never hashes or embeddings). |
| `GET /api/erp/courses` | `STUDENT` | 60/min | Returns enrolled courses only. |
| `GET /api/erp/courses/:courseId/exams` | `STUDENT` + enrollment check | 60/min | Lists published/active exams (never `accessCodeHash` or `sebConfigKeyHash`). |
| `POST /api/exams/:examId/attempts/consent` | `STUDENT` + enrollment + SEB | 10/min | Enforces `users.isAdultVerified === true` (DPDP Rule 10; routes `<18` to manual non-AI path), verifies exam open window & optional access code; creates/resumes `CONSENTED` attempt, **binds initial `activeSessionId`**, and persists `consentAcceptedAt`, `consentVersion`, `consentIpHash`. *(Same-tab SPA route `/exam/:examId` — external `launch-token` exchange is reserved for LTI 1.3 / SEB in `docs/lti-integration-contract.md`.)* |
| `POST /api/attempts/:id/enroll` | `STUDENT` + ownership + SEB | 10/min | Accepts JSON `{ frameWebpBase64, baselineMetricsJson, enrolledDeviceId }` (decoded `<= 51_200` raw bytes, `RIFF....WEBP` magic bytes). Server decodes frame via `sharp`, computes **`serverMeanLuma`** server-side, computes the ERP photo embedding **on-the-fly** from `users.erpPhotoPath` (never persisted in `users`), runs **YuNet + SFace** (`onnxruntime-node`), enforces `serverFaceCount === 1`, and encrypts/stores the enrollment frame (AES-256-GCM). **3-band ERP match:** `>= 0.36` Verified; `0.25–0.359` logs `erp_low_confidence_match` (`AMBER`, P2) for visual check; `< 0.25` allows up to 2 retries then proceeds with mandatory `erp_enrollment_mismatch` (`HARD`, P1). Transitions to `IN_PROGRESS`, stamps server `startedAt`/`endsAt`, returns `{ endsAt, beaconToken, challengeNonce, lastAcceptedSeq: 0, enrollmentEmbedding, accommodationFlags }`. |
| `GET /api/attempts/:id/questions` | `STUDENT` + ownership + SEB | 30/min | Requires `status === 'IN_PROGRESS'`. Deterministically shuffles question & MCQ option order via `questionOrderSeed`. Explicit projection returns `{ id, type, promptMarkdown, options: [{ optionId, text }], starterCode, sampleTests, maxMarks, timeLimitMs }` — **never** `answerKeyJson` or `hiddenTestsJson`. |
| `GET /api/attempts/:id/sync` | `STUDENT` + ownership + SEB | 30/min | Full `F5` reload & Wi-Fi recovery endpoint reading strictly from SQLite (zero RAM/DB split): returns `{ remainingMs, savedAnswers, challengeNonce, beaconToken, lastAcceptedSeq, enrollmentEmbedding, baselineMetrics, accommodationFlags, enrolledDeviceId }`. |
| `PUT /api/attempts/:id/answers` | `STUDENT` + ownership + SEB | 60/min | Upserts answer by `(attemptId, questionId)` if `clientRevision >= storedRevision` and `status === 'IN_PROGRESS'` and `now <= endsAt + 15_000`. Rejects `sourceCode > 65_536` bytes. |
| `POST /api/attempts/:id/run-sample` | `STUDENT` + ownership + SEB | 12/min (1 run / 5s) | Executes student Python code strictly against `questions.sampleTestsJson` (never `hiddenTestsJson`) inside `DockerEphemeralRunner` (`2s` per-test timeout, `kind = 'SAMPLE'`), returning `{ results: [{ id, stdout, stderr, verdict, runtimeMs }] }`. Replaces client-side Pyodide in Part-1. |
| `POST /api/attempts/:id/heartbeat` | `STUDENT` + ownership | 20/min | Validates monotonic `seq`, checks `challengeNonce` against a **2-nonce rolling window** (resilient to single Wi-Fi packet loss), clamps client event timestamps to `[startedAt, now + 5_000]`, caps `<= 25` events per payload (`<= 32 KB`, `<= 500` events/attempt). **Writes directly to SQLite WAL inside a single synchronous `db.transaction()`** (zero RAM write-behind buffer). Updates 10s cohort-correlation ring in memory, returns `{ nextChallengeNonce, serverTime, spotCheck?: { nonce, livenessType, deadlineMs, tintRgb? } }`. |
| `POST /api/attempts/:id/beacon-flush` | `Origin` + `beaconToken` | 10/min | Same-origin unload-only idempotent save of dirty answers and pending events. Cannot change attempt status or submit. |
| `POST /api/attempts/:id/spot-check` | `STUDENT` + ownership | 10/min | Validates pending `spot_checks.nonce` within `deadlineAt` (`10s` for `SILENT_KEYFRAME`; `4s` for `SCREEN_LUMINANCE`). Accepts JSON `{ nonce, primaryWebpBase64, tintWebpBase64? }`, verifying `RIFF....WEBP` magic bytes (`<= 51_200` raw bytes per frame). Runs server **YuNet + SFace**: matches strictly against **same-session `enrollmentEmbedding`** (`serverCosineEnroll < 0.40` or `serverFaceCount !== 1` or missed -> `server_spot_check_fail`, `HARD`, P1) and records `serverCosineErp` as metadata. For `SCREEN_LUMINANCE` (issued only when **`serverMeanLuma < 140`**), requires the **before-tint + during-tint frame pair** (`~300 ms` apart) and checks `livenessDeltaFace > livenessDeltaBg` (solo fail -> `AMBER`, corroborated with `static_or_looped_video` or SFace fail -> `RED`). |
| `PUT /api/attempts/:id/evidence` | `STUDENT` + ownership | 20/min | Accepts JSON `{ eventId?, reason, priorityRank, frameWebpBase64, capturedAt }`. Verifies `RIFF....WEBP` magic bytes, decoded `sizeBytes <= 51_200`, priority-eviction cap `<= 8` `EVENT` frames per attempt. Computes SHA-256, encrypts via AES-256-GCM (`keyVersion: 'v1'`), writes to UUID file outside webroot, sets `expiresAt = now + 30d`. |
| `POST /api/attempts/:id/submit` | `STUDENT` + ownership | 5/min | Inside **one atomic SQLite CAS transaction**: upserts any optional final inline `answers` array (eliminating debounced auto-save race on submit), then executes `UPDATE attempts SET status = 'GRADING', submittedAt = ? WHERE id = ? AND status = 'IN_PROGRESS'`. Grades MCQ (`optionId` match), Fill-in-Blank, One-Word immediately, enqueues coding hidden-test jobs (`kind = 'HIDDEN'`) to `DockerEphemeralRunner`, computes `autoScore` + `triageEvaluator` -> `GRADED`. |
| `GET /api/attempts/:id/result` | `STUDENT` + ownership | 30/min | Returns published score, question verdicts, and appeal status once `FINALIZED` (never internal thresholds or raw detector telemetry). |
| `POST /api/attempts/:id/appeal` | `STUDENT` + ownership | 5/min | Submits student appeal note (`<= 2_000` chars); sets `appealStatus = 'OPEN'` and automatically sets `legalHold = true` to pause 30-day evidence purge. |
| `POST /api/professor/exams` | `PROFESSOR` + course check | 30/min | Creates/updates exam metadata, open window, `requireSeb`, `sebConfigKeyHash`, and department policy presets. |
| `PUT /api/professor/exams/:id/questions` | `PROFESSOR` + course check | 30/min | Zod-validated bulk JSON/form question authoring (MCQ, Fill-in-Blank, One-Word, Coding with sample + hidden test cases). |
| `PUT /api/professor/exams/:id/accommodations/:studentId` | `PROFESSOR` + course check | 60/min | Sets per-student `AccommodationFlags` (`allowScratchPaper`, `allowScreenReaderBlur`, `relaxGaze`, `relaxLipAudio`). |
| `GET /api/professor/exams/:id/triage` | `PROFESSOR` + course check | 60/min | Returns KPI strip counts (`Submitted`, `GREEN`, `AMBER`, `RED`, `Appeals`) and Red-first attempt list. |
| `POST /api/professor/exams/:id/finalize` | `PROFESSOR` + course check | 10/min | Bulk-finalizes all `GRADED` `GREEN` attempts (setting `finalScore = autoScore`) and all `REVIEWED` attempts to `FINALIZED`, enabling `GET /result` and starting the 24h biometric embedding purge clock. Appends per-attempt `ATTEMPT_FINALIZED` audit row. |
| `GET /api/professor/attempts/:id/evidence-card` | `PROFESSOR` + course check | 60/min | Returns identity asset IDs (`ERP`, `Enrollment`, `Worst`), `erpMatchCosine`, top 5 severity-sorted events, coding paste diff + `coding_executions` hidden-test verdicts, appeal text, and `audit_actions`. Appends **1** serialized `EVIDENCE_CARD_OPENED` entry inside `db.transaction(...).immediate()`. |
| `GET /api/professor/evidence/:assetId` | `PROFESSOR` + course check | 120/min | Decrypts AES-256-GCM asset in memory; streams `image/webp` with `Cross-Origin-Resource-Policy: same-origin`, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store`. Logs raw fetch to structured server log (not chained `audit_actions`) so parallel image loads never contend on the chain lock. |
| `POST /api/professor/attempts/:id/decision` | `PROFESSOR` + course check | 30/min | Records professor policy action (`APPROVE_MARKS`, `HOLD_VIVA`, `APPLY_POLICY_PENALTY`, `ZERO_CONFIRM_MISCONDUCT`, `RESOLVE_APPEAL`), updates `finalScore` & `legalHold`, transitions to `REVIEWED` (or `FINALIZED` if confirmed), and appends per-attempt SHA-256 hash-chained `audit_actions` row. |
| `GET /api/professor/exams/:id/export.csv` | `PROFESSOR` + course check | 10/min | Streams CSV with formula-injection sanitization (prefixes `'` to any cell matching `/^[=+\-@\t\r]/` before RFC 4180 quoting). |
| `GET /api/admin/audit-verify/:attemptId` | `PROFESSOR` / `ADMIN` | 30/min | Recomputes per-attempt SHA-256 hash chain over `audit_actions` from `GENESIS = sha256("GENESIS:" + attemptId)` and verifies SHA-256 checksums of all non-purged encrypted evidence blobs on disk. |

*(28 routes total — note `/api/attempts/:id/run-sample` and `/api/professor/exams/:id/finalize` were added while removing popup `launch-token` routes.)*

---

## 5. Server-Authoritative Coding Execution Architecture (`$0` & Isolated)

### 5.1 Unified Server Execution (`DockerEphemeralRunner`) — Zero Pyodide in Part-1
* Both interactive sample runs (`POST /api/attempts/:id/run-sample`, rate-limited 1 run / 5s, `2s` per-test timeout) and authoritative hidden-test grading (`POST /api/attempts/:id/submit`, `3s` per-test timeout) run through the **exact same** `CodeExecutionAdapter` backend (`DockerEphemeralRunner`).
* **Why This Wins for Part-1:** Eliminates `apps/pyodide-sandbox` (`:5174`), cross-origin `postMessage` bridges, `COEP`/`CORP` iframe fragility, ~400 MB of browser RAM, and CPython-vs-Pyodide stdlib mismatches. Client-side Pyodide offload is cleanly documented as a **Part-2 horizontal scaling module** for 500+ concurrent coding exams.
* Hidden test cases (`questions.hiddenTestsJson`) are **never** transmitted to the browser.
* Test schema: `{ id, stdin, expectedStdout, comparisonMode: "EXACT_TRIM" | "LINE_TRIM" | "FLOAT_EPS_1E6", timeLimitMs: 3000, weight }`.

### 5.2 Hardened Trust Boundary (No `expectedStdout` Inside Container)
* Build a minimal runner image (`proctor-py-grader:1.0` based on `python:3.12-slim`) with a read-only `/runner/harness.py` baked in.
* Pass **ONLY** `{ sourceCode, inputs: [{ id, stdin, timeLimitMs }] }` via stdin JSON (`child_process.execFile('docker', args)`, **never `exec()` or shell interpolation**, and **zero host `-v` bind mounts** that break on Windows paths). **`expectedStdout` and test weights NEVER enter the container.**
* Compute dynamic CPU ulimit from the batch: `cpuLimitSec = Math.ceil(sum(timeLimitMs) / 1000) + 5`:
  ```text
  docker run --rm -i
    --network none
    --read-only
    --tmpfs /tmp:rw,noexec,nosuid,size=16m
    --memory 128m --memory-swap 128m
    --cpus 0.5
    --pids-limit 32
    --cap-drop=ALL
    --security-opt no-new-privileges:true
    --user 65534:65534
    --ulimit cpu=<cpuLimitSec>:<cpuLimitSec>
    --ulimit fsize=1048576:1048576
    proctor-py-grader:1.0
    python3 -I /runner/harness.py
  ```
* Inside `/runner/harness.py`:
  1. Write `sourceCode` to `/tmp/solution.py` with mode `0444` (read-only).
  2. For each test input `tc`: create an isolated directory `/tmp/run_<tc.id>`, execute `subprocess.Popen(['python3', '-I', '/tmp/solution.py'], cwd=runDir, stdin=PIPE, stdout=PIPE, stderr=PIPE, start_new_session=True)`, enforce `tc.timeLimitMs / 1000` wall-clock timeout, call `os.killpg(proc.pid, signal.SIGKILL)` on timeout or completion to reap any orphan child processes, truncate stdout/stderr to `65_536` bytes, and `shutil.rmtree(runDir, ignore_errors=True)` before the next test.
  3. Emit raw JSON `{ results: [{ id, stdout, stderr, exitCode, timedOut, runtimeMs }] }` to stdout.
* **Trusted Host Scoring (`apps/api`):** Compare raw outputs against `expectedStdout` using `EXACT_TRIM` / `LINE_TRIM` / `FLOAT_EPS_1E6`, compute weighted partial credit `sum(passedWeight) / sum(totalWeight) * maxMarks`, persist `coding_executions`, and enforce a host-side hard wall-clock kill (`docker kill` + `SIGKILL`).
* **Concurrency & Crash Recovery:** Bounded semaphore `MAX_CONCURRENT_GRADERS = 2` (configurable via `.env`), `codeMaxBytes = 65_536`, `stdoutMaxBytes = 65_536`. On Fastify startup, query `attempts WHERE status = 'GRADING'` and re-enqueue unfinished coding jobs so a restart never strands a student.
* **Docker Socket Rule:** Never mount `/var/run/docker.sock` inside an API container. Run `apps/api` directly on the host during prototype demos; isolate the grading worker on a dedicated internal Linux VM post-grant (plugging `Judge0Adapter` or `PistonAdapter` into `CodeExecutionAdapter` for C, C++, Java, and Python).

---

## 6. Exact ML, Signal-Processing & Scoring Specification (`SCORING_CONFIG_V1`)

### 6.1 Exact Pose, Alignment, YuNet Decoding, Silero VAD & Anti-Spoof Math
1. **Head Pose (MediaPipe `outputFacialTransformationMatrixes: true`):**
   * Matrix `m = result.facialTransformationMatrixes[0].data` is **column-major 4×4** in OpenGL right-handed camera coordinates (`+X` right, `+Y` up, `-Z` forward).
   * Normalize columns `c ∈ {0, 1, 2}`: `len_c = hypot(m[c*4], m[c*4+1], m[c*4+2])`, `R[r][c] = m[c*4 + r] / len_c`.
   * Intrinsic **`R = R_y(yaw) * R_x(pitch) * R_z(roll)`** decomposition:
     * `pitchRad = asin(clamp(-R[1][2], -1, 1))`, `pitchDeg = pitchRad * 180 / PI`.
     * If `|cos(pitchRad)| > 1e-6`: `yawDeg = atan2(R[0][2], R[2][2]) * 180 / PI`, `rollDeg = atan2(R[1][0], R[1][1]) * 180 / PI`.
     * Else (gimbal lock): `yawDeg = atan2(-R[2][0], R[0][0]) * 180 / PI`, `rollDeg = 0`.
   * Calibrated deltas: `Δyaw = yawDeg - baseYaw`, `Δpitch = pitchDeg - basePitch`.
   * **Phase 0 Mandatory Unit + Live Sign Check:** Validate synthetic `+30°` yaw, `-35°` pitch, `+15°` roll matrices in `packages/shared` AND confirm on `/benchmark` that **nodding down yields negative `Δpitch`** and **turning right yields positive `Δyaw`**.
2. **5-Point Umeyama Similarity Warp (`112×112`) — Orbital Anchors, No Iris Drift:**
   * Always extract landmarks from the **raw unmirrored** camera frame (never CSS-mirrored preview).
   * **Primary MediaPipe anchors (gaze-invariant):**
     * Index `0` (viewer-left eye / subject's anatomical right eye): `midpoint(33, 133)` *(fallback to `473` never used for alignment — avoids 15–25% horizontal iris drift during screen reading)*.
     * Index `1` (viewer-right eye / subject's anatomical left eye): `midpoint(362, 263)`.
     * Index `2` (nose tip): `1`.
     * Index `3` (viewer-left mouth corner): `61`.
     * Index `4` (viewer-right mouth corner): `291`.
   * **Runtime Ordering Invariant:** Assert `eye0.x < eye1.x` and `mouth0.x < mouth1.x` before solving Umeyama (if mirrored input slips through, reject/swap deterministically and log diagnostic warning).
   * Canonical SFace `112×112` target coordinates (viewer-left to viewer-right):
     `[(38.2946, 51.6963), (73.5318, 51.5014), (56.0252, 71.7366), (41.5493, 92.3655), (70.7299, 92.2041)]`.
   * Compute optimal 2×3 similarity transform `(scale, cosθ, sinθ, tx, ty)` via closed-form Umeyama least-squares (`packages/shared/src/math/umeyama.ts`) and warp onto `112×112` `OffscreenCanvas` (client) or bilinear-resample raw RGB buffer (server `sharp`), feeding SFace as `[1, 3, 112, 112]` `float32` NCHW **RGB `[0, 255]`** (matching OpenCV `FaceRecognizerSF::feature` `swapRB=true`; YuNet still expects BGR `[0, 255]`).
3. **Server YuNet Raw ONNX Decoder (`face_detection_yunet_2023mar.onnx`):**
   * Letterbox input image (aspect-preserving, zero-padded) to `[1, 3, 640, 640]` `float32` NCHW, BGR `[0, 255]`, storing `{ scale, padX, padY }`.
   * Decode all **12 raw multi-scale output tensors** across strides `s ∈ {8, 16, 32}` (`cls_{s}`, `obj_{s}`, `bbox_{s}`, `kps_{s}`):
     * Score = `sqrt(clamp(cls, 0, 1) * clamp(obj, 0, 1))`; discard `< 0.60`.
     * Decode `bbox` center `(anchorX + dx*s, anchorY + dy*s)` and size `(exp(dw)*s, exp(dh)*s)`.
     * Decode 5 keypoints `(anchorX + kx*s, anchorY + ky*s)` in viewer-left-eye, viewer-right-eye, nose, viewer-left-mouth, viewer-right-mouth order (verify `kps[0].x < kps[1].x`).
   * Run greedy NMS (`IoU <= 0.30`, top-K `5000` pre-NMS / `750` post-NMS), then map boxes and keypoints back to original image pixels using inverse letterbox `{ scale, padX, padY }`.
   * **Phase 0 Cross-Pipeline Parity Gate (`bench/verifySfaceParity.ts`):** Test **full raw-frame parity** — raw webcam image -> MediaPipe + orbital Umeyama + SFace (browser) vs. same raw image -> YuNet 12-tensor decoder + Umeyama + SFace (Node) — asserting `samePerson > 0.60`, `diffPerson < 0.20`, and **`|cosWeb - cosNode| < 0.03`**.
4. **Audio-Visual Lip Fusion (`audioVad.ts` — Silero VAD):**
   * Single unified speech detector: **Silero VAD (`silero_vad.onnx`, ~2.2 MB, MIT)** running inside the **same `onnxruntime-web` WASM runtime** as SFace (zero `@mediapipe/tasks-audio` runtime). Resample microphone stream via `AudioWorklet` to `16 kHz` mono float32 `[1, 512]` (32 ms frames), maintaining LSTM state `[2, 1, 128]` across frames.
   * Visual lip signal `L(t) = blendshape('jawOpen') + 0.5 * blendshape('mouthFunnel')`.
   * Trigger `audio_visual_speech` (`SOFT`, P5; exempted by `relaxLipAudio`) **only** when Silero VAD speech probability `> 0.50` (averaged over rolling 1s window; fallback adaptive 30s 20th-percentile `300–3400 Hz` energy floor `+ 10 dB` only if AudioWorklet fails) AND rolling 2s variance `Var(L) > 0.012` continuously for `>= 3.0s`.
5. **Video Loop / Virtual Camera Anti-Spoof (Jitter-Tolerant):**
   * Compute **central-crop raw pixel MAD (Mean Absolute Difference)** plus a 64-bit `dHash` every `1s` into a 60-second ring buffer.
   * Flag `static_or_looped_video` (`HARD`, P1) when:
     * Raw pixel `MAD < 0.001` for `>= 8s` (mathematically frozen buffer, immune to motionless students under real webcam sensor noise), **OR**
     * **Sequence autocorrelation:** a contiguous sequence of `>= 5` non-static 1 Hz frames matches an earlier window `t - P` (`P >= 4s`) with **mean Hamming distance `<= 3`** (resilient to 29.97 vs 30 fps WebRTC phase drift on OBS loops).
   * Flag `virtual_camera_suspected` (`AMBER`) if `MediaStreamTrack.label` matches virtual cam signatures (`/obs|manycam|snap\s*cam|camtwist|v4l2loopback|droidcam|iriun|epoccam/i`) and `camera_device_switched` (`HARD`, P2) if `track.getSettings().deviceId` changes mid-exam.
6. **8 GB Laptop Hardware & Crash Fallbacks:**
   * **Worker -> Main-Thread Fallback:** If `OffscreenCanvas.getContext('webgl2')` fails inside `vision.worker.ts` on budget Intel GPUs/Safari, fall back cleanly to throttled main-thread `1–2 FPS` execution (`runtimeHealth.workerMode = 'MAIN_FALLBACK'`).
   * **1-Time Crash Respawn:** On `worker.onerror`, automatically respawn once and log `worker_crashed_recovered` (`INFO`); only escalate to `worker_or_camera_tamper` if it dies repeatedly or fails to recover.

### 6.2 Frozen Thresholds, Priority Ladder & Triage Rules (`ruleVersion: "v1.0"`)

| Event Type | Source | Severity | Priority | Exact Trigger Condition | Accommodation Exempt? |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `erp_enrollment_mismatch` | SERVER | `HARD` | `P1` | Server YuNet+SFace `erpMatchCosine < 0.25` after 2 retries *(calibrate empirically on real ERP photos in Phase 0)* | No |
| `erp_low_confidence_match` | SERVER | `SOFT` | `P2` | Server YuNet+SFace `0.25 <= erpMatchCosine < 0.36` (visual check on Evidence Card; never auto-`RED`) | No |
| `server_spot_check_fail` | SERVER | `HARD` | `P1` | Server spot-check `serverFaceCount !== 1`, **`serverCosineEnroll < 0.40`** (matched vs. same-session enrollment), or missed `> deadlineAt` | No |
| `identity_mismatch` | CLIENT | `HARD` | `P1` | Periodic SFace (`12s` + re-entry) `cosine < 0.38` for **3 consecutive checks** | No |
| `static_or_looped_video` | CLIENT | `HARD` | `P1` | Central-crop raw pixel `MAD < 0.001` for `>= 8s` OR `>= 5`-frame dHash sequence match (`P >= 4s`, mean Hamming `<= 3`) | No |
| `concurrent_session_detected` | SERVER | `HARD` | `P1` | Second login/device claims active `IN_PROGRESS` attempt | No |
| `worker_or_camera_tamper` | SERVER | `HARD` | `P1` | `videoTrackState === 'ended'` unrecovered `>15s`, heartbeat dead while submitting, or invalid nonce replay | No |
| `multi_face` | CLIENT | `HARD` | `P2` | `faceCount >= 2` continuously for `>= 4.0s` | No |
| `camera_device_switched` | CLIENT | `HARD` | `P2` | Active camera `deviceId` changes after enrollment | No |
| `automation_driver_detected` | CLIENT | `HARD` | `P2` | `navigator.webdriver === true` | No |
| `dom_tamper_watermark_removed` | CLIENT | `HARD` | `P2` | `MutationObserver` detects forensic watermark removal/hiding | No |
| `blur_then_external_paste` | CLIENT | `HARD` | `P3` | `editor.onDidPaste` insertion `>30` chars (normalized against internal copy ring; ignores `isUndoing`/`isRedoing`/format) within `15s` of `window.blur >= 8s` | No |
| `external_code_paste` | CLIENT | `HARD` | `P3` | `editor.onDidPaste` `>30` chars not in internal copy ring (ignores Undo/Redo/Format/autocomplete; `>= 2` -> `RED`; `1` -> `AMBER`) | No |
| `face_missing` | CLIENT | `SOFT`/`HARD` | `P4` | `0 faces` `>= 8s` (`SOFT`); `>= 20s` or `>= 3` times (`HARD`) | No |
| `tab_blur` / `fullscreen_exit` | CLIENT | `SOFT`->`HARD` | `P4` | `1–2` times -> `AMBER`; `>= 3` times -> `RED` (exempt if `allowScreenReaderBlur` for brief `<3s` assistive blur; instant accidental `Esc` fullscreen exit + re-enter `<3s` with zero `window.blur` logged as `INFO`) | Partial |
| `head_away` | CLIENT | `SOFT` | `P5` | Standard: `|Δyaw| > 32°` or `Δpitch < -25°` or `> 28°` for `>= 4s`. Coding Mode / `allowScratchPaper`: `Δpitch < -45°`, `|Δyaw| > 35°` for `>= 5s` | `relaxGaze` |
| `audio_visual_speech` | CLIENT | `SOFT` | `P5` | **Silero VAD prob `> 0.50`** (1s avg; fallback energy floor `+ 10 dB`) AND lip variance `Var(L) > 0.012` continuously for `>= 3.0s` | `relaxLipAudio` |
| `liveness_luminance_low_delta` | SERVER | `SOFT` | `P5` | Issued only when **`serverMeanLuma < 140`**; before/during tint pair (`~300 ms` apart, `4s` deadline) fails `livenessDeltaFace > livenessDeltaBg`. Solo -> `AMBER`; corroborated with `static_or_looped_video` or SFace fail -> `RED` | No |
| `multi_monitor_detected` / `virtual_camera_suspected` / `network_drop` | CLIENT/SERVER | `SOFT` | `P6` | Logged as `AMBER` context; never solo `RED` (`multi_monitor_detected` suppressed when exam sets `ignoreExternalDisplayForDemo = true` for projector pitches) | No |

* **Correlation Dampener:** Suppresses auto-escalation (`isCorrelatedArtifact = true`) ONLY when `activeCohortSize >= 10` AND `affectedStudents / activeCohortSize >= 0.30` within a 10-second sliding window.
* **Snapshot Cap:** Hard limit of **8 event snapshots** (`480×270` WebP, quality `0.65`, `<= 50 KB` each) + 1 enrollment snapshot + 2–3 server spot-check keyframes (`< 280 KB/student` total). Higher priority (`P1` -> `P6`) overwrites lower priority when full, with a 5-second per-type cooldown.
* **Bucket Classification (`triageEvaluator.ts`):**
  * **`RED` (Review Required):** `>= 1` non-exempted, non-dampened `HARD` event OR `>= 3` `tab_blur`/`fullscreen_exit` events OR `>= 2` `external_code_paste` events.
  * **`AMBER` (Low Priority):** `0` RED triggers AND (`1–2` blurs/fullscreen exits OR `1` `external_code_paste` OR `erp_low_confidence_match` OR `>= 3` sustained soft events OR `multi_monitor_detected` OR `virtual_camera_suspected` OR `liveness_luminance_low_delta` OR `network_drop > 30s`).
  * **`GREEN` (Auto-Clear):** Everything else.

---

## 7. Detailed Phase-Wise Build Plan (Phases 0 – 8)

### Phase 0: 48-Hour Kill-Risk Spike, Monorepo Scaffold & Cross-Pipeline Parity Gate
> **Rule:** Prove the 3 riskiest technical pieces on real hardware **before** writing any Mock ERP, auth, or UI styling code.

1. Initialize `pnpm` workspaces: `packages/shared`, `apps/api`, `apps/web`, `bench`, `tests/security`, `docs` (no `apps/pyodide-sandbox`).
2. Install dependencies via `pnpm add` (commit `pnpm-lock.yaml` as exact pin source). Add `.gitignore` entries for binary `.onnx`/`.task` model files and commit **`scripts/setup-models.mjs` (`pnpm setup:models`)** so all 5 remote teammates and GitHub Actions download identical SHA-256-verified weights + sample test face images in one command:
   * MediaPipe WASM + `face_landmarker.task` -> `apps/web/public/ml/`
   * `face_recognition_sface_2021dec_int8.onnx` (`9.9 MB`) -> `apps/web/public/ml/` AND `apps/api/models/`
   * `silero_vad.onnx` (`~2.2 MB`, MIT) -> `apps/web/public/ml/`
   * `face_detection_yunet_2023mar.onnx` (`~340 KB`) -> `apps/api/models/`
3. Configure `apps/web/vite.config.ts` with local Monaco worker bundling (zero jsDelivr CDN), **`server.proxy: { '/api': 'http://127.0.0.1:3001' }`**, and `COOP`/`COEP`/CSP (`connect-src 'self'`, `frame-src 'none'`).
4. Create `.env.example` with startup fail-fast validation (Zod) for `EVIDENCE_ENC_KEY_V1` (32-byte hex), `SESSION_SECRET`, `BEACON_HMAC_SECRET`, `ALLOWED_WEB_ORIGIN`, `MAX_CONCURRENT_GRADERS`, `MAX_CONCURRENT_ML_JOBS`.
5. Lock Zod DTOs, `SCORING_CONFIG_V1`, `canonicalJson.ts`, Euler pose math (with **synthetic `+30°` yaw / `-35°` pitch / `+15°` roll matrix unit tests**), and 5-point orbital Umeyama warp inside `packages/shared`.
6. **Spike A — MediaPipe Worker on Windows:** Verify `@mediapipe/tasks-vision` + `OffscreenCanvas` loads cleanly inside a Vite module worker on your actual Windows laptop (testing `MAIN_FALLBACK` if ANGLE/WebGL fails).
7. **Spike B — YuNet 12-Tensor Decoder & Full Cross-Pipeline Parity (`bench/verifySfaceParity.ts`):** Implement YuNet decoding + NMS + inverse letterbox in `apps/api`, and verify **raw-frame end-to-end cosine**: raw image -> MediaPipe orbital Umeyama + SFace (browser) vs. same raw image -> YuNet + Umeyama + SFace (Node), asserting `same > 0.60`, `diff < 0.20`, and **`|cosWeb - cosNode| < 0.03`**. Measure SFace cosine on **5–10 real college ID photos vs. live webcam frames** to validate/tune the `0.25 / 0.36` ERP enrollment bands.
8. **Spike C — Docker-on-Windows Runner Smoke Test:** Build `proctor-py-grader:1.0`, execute a sample `execFile('docker', args)` test with all locked flags + `os.killpg` cleanup, and measure startup latency + WSL2 RAM usage (apply `.wslconfig` `memory=1GB` if single-machine 8 GB).
* **Exit Gate:** `pnpm typecheck` passes; `SharedArrayBuffer` defined on `:5173`; Monaco loads offline; Euler unit tests + live sign check pass; full cross-pipeline parity passes; Docker Windows smoke test completes cleanly.

### Phase 1: Edge AI Vision Worker, Silero VAD & 15-Minute Hardware Benchmark
1. Implement `apps/web/src/workers/vision.worker.ts`:
   * Load MediaPipe `FaceLandmarker` (`numFaces: 3`, `outputFaceBlendshapes: true`, `outputFacialTransformationMatrixes: true`) + `onnxruntime-web` SFace INT8 (`executionProviders: ['wasm']`) on **raw unmirrored frames**.
   * Transfer webcam frames via `createImageBitmap(video)` and **always call `bitmap.close()` inside `finally`**.
   * Adaptive duty-cycling: `2 FPS` idle -> `5 FPS` burst for 5s on motion/blur/face-count change.
   * Software luminance normalization (`meanLuma < 55` gamma boost + `low_lighting` health flag).
   * `webglcontextlost` recovery -> automatic drop to `delegate: 'CPU'` at `1 FPS`.
   * Intrinsic `R_y * R_x * R_z` Euler pose, orbital 5-point Umeyama `112×112` warp + SFace cosine check every 12s & on face re-entry, and **sequence-autocorrelation 64-bit `dHash` loop detector** + raw pixel MAD freeze check.
2. Implement `apps/web/src/proctoring/audioVad.ts` (**Silero VAD `silero_vad.onnx`** via `AudioWorklet` -> `16 kHz` `[1, 512]` chunks inside the existing `onnxruntime-web` runtime, fused with MediaPipe lip variance; adaptive energy floor fallback only if AudioWorklet fails).
3. Build standalone `/benchmark` page showing real-time FPS, `inferenceP95Ms`, JS heap MB, delegate, cosine similarity, yaw/pitch (with sign-check indicator), face count, dHash autocorrelation distance, and Silero VAD speech fusion state.
* **Exit Gate:** 15-minute soak test on an 8 GB student laptop achieves `inferenceP95Ms < 120ms`, flat heap/VRAM (no leak), responsive UI, and verified detections for multi-face, face-swap, frozen/looped frame, and talking aloud (while ignoring silent lip reading).

### Phase 2: Hardened Backend API, Server YuNet+SFace Verifier & Background Sweepers
1. Implement 13-table Drizzle SQLite schema (`apps/api/src/db/schema.ts`) with WAL pragmas, FK constraints, and unique indexes (zero `erpEmbeddingJson` on `users`) + Mock University ERP seed (`apps/api/src/db/seed.ts`: 1 professor, 2 courses, 15 adult students + 1 under-18 test student with ERP photos, 1 mixed exam with sample & hidden coding tests).
2. Implement security middleware (`apps/api/src/plugins/security.ts`): `@fastify/helmet`, strict same-origin handling, `@fastify/rate-limit`, `@node-rs/argon2` login + single-session lock, `Origin` + `X-Requested-With` CSRF guard, `/beacon-flush` HMAC validator, RBAC ownership hooks, and optional canonical SEB hash middleware.
3. Implement Server ML Verifier (`apps/api/src/services/serverFaceVerifier.ts`): decodes uploaded WebP via `sharp`, computes **`serverMeanLuma`**, runs **YuNet 12-tensor decoder** for authoritative `serverFaceCount` + 5 keypoints, runs Umeyama warp + **SFace INT8** (`onnxruntime-node`), and computes ERP embedding on-the-fly during enrollment behind a bounded concurrency semaphore (`MAX_CONCURRENT_ML_JOBS = 2–4`, `intraOpNumThreads: 2`).
4. Implement AES-256-GCM Encrypted Evidence Store (`apps/api/src/services/storage.ts`): verifies `RIFF....WEBP` magic bytes, `<= 50 KB`, computes SHA-256, encrypts with `EVIDENCE_ENC_KEY_V1` (`ivHex`, `authTagHex`, `keyVersion: 'v1'`), writes UUID files outside webroot, and decrypts in-memory only for authorized professor requests.
5. Implement Synchronous Heartbeat Handler + Spot-Check Scheduler (`apps/api/src/services/spotCheckScheduler.ts`): rolling 2-nonce cache, clock-skew clamping, flood caps (`<=25`/hb, `<=500`/attempt), **direct synchronous SQLite WAL writes per heartbeat** (no 60s write-behind buffer), in-memory 10s `cohort >= 10` correlation ring, and 2–3 random server spot-checks per exam (before/during luminance pair issued only when `serverMeanLuma < 140`).
6. Implement Per-Attempt SHA-256 Hash-Chained Audit Ledger (`apps/api/src/services/auditChain.ts` using `canonicalJson` + `db.transaction(...).immediate()`), 15-second Auto-Submit Sweeper (`endsAt + 15s`), and Hourly DPDP TTL Purge Cron (purges `attempts.enrollmentEmbeddingJson` 24h after `FINALIZED`, unlinks expired `evidence_assets` after 30d unless `legalHold = true`, retains `audit_actions` `>= 1 year`).
* **Exit Gate:** Backend unit + integration tests pass across auth, RBAC, CSRF, SEB hash verification, YuNet+SFace server matching, `serverMeanLuma` tamper defense, AES-256-GCM round-trip, per-attempt hash-chain verification, and TTL purge.

### Phase 3: Hardened Server-Authoritative Coding Execution Engine (`DockerEphemeralRunner`)
1. Build `apps/api/src/services/codeRunner/` with `CodeExecutionAdapter`, bounded job queue (`MAX_CONCURRENT_GRADERS = 2`), dynamic `--ulimit cpu`, and `DockerEphemeralRunner` invoking `execFile('docker', args)` with non-privileged security flags (`--network none --read-only --pids-limit 32 --memory 128m --cap-drop=ALL --security-opt no-new-privileges:true --user 65534:65534`).
2. Bake read-only `/runner/harness.py` receiving **only** `{ sourceCode, inputs: [{ id, stdin, timeLimitMs }] }` (never `expectedStdout` or weights), running each test in an isolated `/tmp/run_<id>` dir with `0444` `solution.py`, `start_new_session=True`, and `os.killpg` cleanup. Implement trusted host comparison (`EXACT_TRIM`, `LINE_TRIM`, `FLOAT_EPS_1E6`) and weighted partial scoring in Node.js.
3. Wire `POST /api/attempts/:id/run-sample` (`kind = 'SAMPLE'`, `2s` timeout, 1 run / 5s) and hidden-test grading on `POST /api/attempts/:id/submit` (`kind = 'HIDDEN'`, `3s` timeout) + startup recovery for stranded `GRADING` attempts.
4. Build `apps/web/src/components/CodingWorkspace.tsx` embedding self-hosted Monaco Editor + Run/Debug Console + Run Sample Tests button calling `/run-sample`.
* **Exit Gate:** `while True: pass` stops at 2s/3s via `os.killpg`; test 1 filling `/tmp` or spawning background processes cannot break test 2; container inspects show zero `expectedStdout`; 4 TLEs + 6 ACs yield exact 60% partial credit (never container `ERR`); hidden tests update `coding_executions` + `attempts.autoScore`.

### Phase 4: Student Mock ERP, Clean Same-Tab Route, DPDP Consent Gate, Pre-Flight & Enrollment Anchor
1. Build Mock ERP views (`ErpStudentHome.tsx`) in the **Editorial / Academic Neubrutalism** design system (Lucide vector icons, zero emojis). Clicking **Start Exam** navigates cleanly to same-tab full-viewport SPA route `/exam/:examId` (no fragile `window.open` popup).
2. Build DPDP Consent & Age Gate (`ExamConsent.tsx`): blocks `<18` (`!isAdultVerified`) with manual non-AI exam instructions; persists consent version, timestamp, and IP hash for verified adults.
3. Build 30-Second Pre-Flight Wizard (`PreExamCheck.tsx`): Chromium check (`screen.isExtended` support), multi-monitor check (respecting `ignoreExternalDisplayForDemo`), virtual-cam label check, explicit `DOMException` recovery messages (`NotAllowedError`, `NotFoundError`, `NotReadableError` for Windows Zoom/Teams/OBS camera locks, `OverconstrainedError`), backlighting check (`backlitRatio`), 5s FPS check, server-verified **YuNet + SFace** 3-band enrollment match against ERP photo (computed on-the-fly), and 10s/60s baseline pose & noise-floor calibration.
* **Exit Gate:** Under-18 test account cannot enter AI proctoring; locked Windows camera & backlit face display actionable guidance; proxy enrollment lands `erp_enrollment_mismatch` (`HARD`, P1); slightly aged ERP photo lands `AMBER` `erp_low_confidence_match`; valid student transitions cleanly to `IN_PROGRESS`.

### Phase 5: Exam Engine, Reload/Offline Resilience & Full Software Anti-Cheat
1. Build `QuestionPane.tsx` using a `100dvh` Editorial Neubrutalism flexbox layout with a collapsible question drawer (verified at `1280×650` for 150% Windows DPI scaling): deterministic `optionId` shuffling, DOMPurify-sanitized Markdown prompts (zero XSS), `MCQ` / `FILL_BLANK` / `ONE_WORD` / `CODING` views, server-synced countdown timer.
2. Build dynamic **Forensic Watermark** overlay (`enrollmentNo + attemptId + timestamp`, semi-transparent diagonal CSS grid) watched by a **`MutationObserver`** that logs `dom_tamper_watermark_removed` (`HARD`, P2) and re-injects the node if deleted or hidden via DevTools.
3. Build `softwareMonitor.ts`:
   * Fullscreen lock with Monaco `Esc` protection (intercept `Escape` inside Monaco when autocomplete/hover widgets are open, acquire Chromium `navigator.keyboard.lock(['Escape'])` with an explicit on-screen Exit button, and classify instant `<3s` exit+re-enter with zero `window.blur` as `INFO`).
   * **OS Power & Media Resilience:** Acquire Screen Wake Lock (`navigator.wakeLock.request('screen')`, re-acquired on `visibilitychange`), run the 5s heartbeat interval inside a Web Worker (avoiding Battery Saver / background main-thread throttling), and monitor `videoTrack` vs. `audioTrack` separately (Bluetooth headset disconnect falls back to built-in mic as `audio_device_recovered` `INFO`; video disconnect shows a 15s reconnect countdown before flagging tamper).
   * Mask-on-blur overlay, `dragstart`/`drop` block on MCQ/text inputs, `@media print { body { display: none !important; } }`, `navigator.webdriver` check, `deviceId`-switch monitor, and automatic **Coding Mode** (widens downward pitch threshold to `-45°` while distinguishing `editor.onDidPaste` from `onDidChangeModelContent`, exempting `e.isUndoing || e.isRedoing` / format / autocomplete, and normalizing CRLF/indentation against the internal copy ring).
4. Build `IndexedDB` + `GET /sync` reload recovery, same-origin `pagehide` `navigator.sendBeacon('/api/attempts/:id/beacon-flush', ...)`, and final inline `answers` submission inside `POST /submit`.
* **Exit Gate:** `F5` reload and 20s Wi-Fi drop preserve 100% of code/answers and server timer; typing final code and immediately hitting Submit grades the latest line; `Ctrl+Z` / `Shift+Alt+F` / autocomplete never trigger `external_code_paste`; pressing `Esc` in Monaco does not exit fullscreen; deleting the watermark re-injects it and logs `HARD` tamper; manual Python typing stays `GREEN`.

### Phase 6: Interval Aggregator, Priority Snapshot Cap & Triage Evaluator
1. Implement `eventAggregator.ts` (1.5s debounce interval merging) and `snapshotManager.ts` (8-frame P1–P6 severity-priority ring cap, `<= 50 KB` WebP, 5s per-type cooldown).
2. Implement `triageEvaluator.ts` (`ruleVersion: "v1.0"`) applying accommodation exemptions, ignoring `isCorrelatedArtifact` events, combining client + server events (`erp_enrollment_mismatch`, `erp_low_confidence_match`, `server_spot_check_fail`, `worker_or_camera_tamper`), and producing human-readable `riskSummaryJson` + `GREEN`/`AMBER`/`RED`.
* **Exit Gate:** `vitest` suite passes 15+ edge-case tests (priority eviction, accommodation override, `cohort >= 10` dampener threshold, solo luminance -> `AMBER` vs. corroborated -> `RED`, 3-band ERP matching).

### Phase 7: Professor 95/5 Dashboard, 15-Second Evidence Card, Bulk Finalize, Student Appeal & LTI 1.3 Spec
1. Build `ProfessorExamSetup.tsx` (question JSON/form authoring with Zod validation, SEB toggle + `sebConfigKeyHash`, per-student accommodation toggles, department policy presets).
2. Build `ProfessorTriage.tsx` (KPI strip, Red-first list, auto-cleared Green bucket, **`Finalize All Green & Reviewed` button** calling `POST /api/professor/exams/:id/finalize`, formula-safe CSV export).
3. Build `EvidenceCardModal.tsx` (Identity strip: ERP | Enrollment | Worst Flagged Frame via same-origin decrypted stream; `erpMatchCosine` badge; top 5 severity-sorted events; coding paste diff + hidden-test verdicts; student appeal text; professor-owned policy buttons writing per-attempt hash-chained `audit_actions`).
4. Build `StudentAppealView.tsx` (post-`FINALIZED` result + appeal submission triggering `legalHold = true`).
5. Author `docs/lti-integration-contract.md` (LTI 1.3 OIDC login `state`/`nonce`, JWKS JWT validation, read-only roster/photo claim mapping, AGS grade passback, and external launch-token handoff—zero direct ERP DB access).
* **Exit Gate:** Professor audits 2 Red cards out of 30 seeded attempts, clicks Finalize, verifies student sees score and can submit appeal triggering `legalHold`, verifies per-attempt audit hash-chain via `/api/admin/audit-verify/:id`, and exports formula-safe CSV in under 2 minutes.

### Phase 8: 60-Clip Multi-Volunteer ML Benchmark + 18-Case Automated Security Test Suite & Pitch Prep
1. **60-Clip Multi-Volunteer Labeled ML Benchmark (`bench/runBenchmark.ts`):**
   * Collect across **`>= 6` diverse volunteers** (varied skin tones, glasses, lighting, laptops) rather than only the 2 authors: 30 honest clips (glasses, dim hostel lighting, manual coding keyboard glances, yawning, silent lip reading, brief `<2s` pass-by, Wi-Fi drop) + 30 cheat clips (ERP proxy, mid-exam swap, 2nd person `>=5s`, talking aloud, blur+paste, jittered OBS MP4 loop, worker kill). Maintain a deterministic 30-clip subset for fast CI regression.
   * Report point estimates **with 95% Wilson confidence intervals** honestly in `bench/report.md`: targets **False-Red Rate `< 5%`**, **Cheat Recall `>= 90%`**, **`inferenceP95Ms < 120ms`** on 8 GB laptop, **`< 280 KB/student`** total encrypted evidence storage.
2. **18-Case Automated Security Test Suite (Split Into 5 Zero-Conflict Files Under `tests/security/`):**
   * `tests/security/yug.auth-core.spec.ts` (**Yug:** `#1, #2, #3, #10, #11, #15, #16`)
   * `tests/security/nisharg.ml-dpdp.spec.ts` (**Nisharg:** `#6, #7, #8, #9, #12, #18`)
   * `tests/security/nisharg.docker-isolation.spec.ts` (**Nisharg:** `#4, #5`)
   * `tests/security/mitansh.docker-audit.spec.ts` (**Mitansh — pure Node/SQLite:** `#14, #17`)
   * `tests/security/karan.xss-ui.spec.ts` (**Karan:** `#13`)
   1. BOLA/IDOR: Student A tries reading/submitting Student B's attempt (`403`).
   2. Answer-key leakage: Inspect `GET /questions` JSON for zero `answerKeyJson` fields.
   3. Hidden-test leakage: Inspect `GET /questions` JSON and `/run-sample` for zero `hiddenTestsJson` / `expectedStdout`.
   4. Client coding-score forgery: Tampered submit payload cannot alter server Docker score.
   5. Docker grader isolation & partial credit: Container receives no `expectedStdout`; filling `/tmp` or spawning orphan processes in test 1 or hitting 4 TLEs still preserves 6/10 weighted partial credit.
   6. ERP proxy bypass & zero permanent biometrics: Enrollment with wrong face triggers `erp_enrollment_mismatch` -> forced `RED`; `users` table contains no face embedding column.
   7. Server YuNet+SFace spot-check & `serverMeanLuma` defense: Client sends `meanLuma: 200` and `faceCount: 1`, server still issues luminance check when decoded WebP `< 140` and flags 2-face spot-check (`server_spot_check_fail`, `RED`).
   8. Heartbeat replay & nonce tamper: Replaying old `seq`/expired nonce rejected and flagged.
   9. Clock-skew / duration spoofing: Backdated timestamps clamped to server bounds.
   10. Concurrent login lock: Second device login during `IN_PROGRESS` revokes old session / logs `HARD`.
   11. Atomic double-submit race & inline final answer: 5 parallel `POST /submit` calls with a final code edit spawn exactly 1 grading run using the latest code.
   12. File upload hardening: Oversized (`>50 KB`), PNG/HTML polyglot, and `../` filename rejected (`400`).
   13. Stored XSS: `<script>` / `<img onerror=...>` in imported question prompt neutralized by DOMPurify.
   14. CSV formula injection: Student name `=cmd|' /C calc'!A0` exported safely with leading `'`.
   15. Brute-force protection: 6th failed login within 60s returns `429`.
   16. SEB canonical hash check: Valid `X-SafeExamBrowser-ConfigKeyHash` (with `?query` preserved and `#fragment` stripped) passes; wrong hash returns `403`.
   17. At-rest encryption & per-attempt audit chain: Raw file on disk has no `RIFF....WEBP` plaintext header; mutating 1 DB audit row fails `/api/admin/audit-verify/:id`.
   18. DPDP retention & `legalHold`: Running TTL purge cron deletes `>24h` `attempts.enrollmentEmbeddingJson` and `>30d` non-held snapshots while preserving `legalHold = true` snapshots and `audit_actions`.
3. **5-Minute Live Grant Pitch Rehearsal (2-Laptop LAN Setup Recommended):**
   * Minute 1: Verified competitor cost gap (`$0` self-hosted vs. Respondus/Honorlock/ProctorU/AutoProctor).
   * Minutes 2–3: Live student exam (Mock ERP -> ERP photo match -> server-graded Python run/debug -> live face-swap + blur-paste + honest coding + Wi-Fi drop/`F5` reload recovery).
   * Minute 4: Professor 95/5 dashboard -> 15-Second Evidence Card -> policy action -> bulk Finalize -> per-attempt audit hash-chain verify -> CSV export.
   * Minute 5: Present `bench/report.md` (with 95% Wilson CIs), 18/18 passing security tests, `docs/lti-integration-contract.md`, and Part-2 Post-Grant Roadmap (Optional Pyodide browser offload, Judge0/Piston Linux VM, Red-Team Bounty, Campus Bias Audit, 500-Student Load Test, Shadow-Mode Pilot).

---

## 8. Practical 2-Tier Delivery Cutline & Vertical Slice Rule

Build strictly **spike-first, then thin vertical slice, then harden** so a tight deadline never leaves an unfinished demo:

* **Step 0 — 48-Hour Kill-Risk Spike:** Prove MediaPipe worker, YuNet 12-tensor + raw-frame SFace parity (plus real college ERP photo check), and Docker-on-Windows flags before building UI.
* **Step 1 — Thin End-to-End Vertical Slice (Week 1–2):** Ship one working ugly loop first: `Login -> Consent -> Enrollment -> 1 MCQ + 1 Coding -> /run-sample -> Submit (Docker Grade) -> Professor Evidence Card -> Finalize`.
* **Tier 1 — Core Grant-Demo MVP (~5,000–6,500 LOC, Ship First):**
  * Phases 0–6 core + Phase 7 Dashboard/Evidence Card/Finalize/LTI doc + 8 critical security tests (`SEC-01`–`SEC-05`, `SEC-09`, IDOR, hidden-test leak, ERP proxy check, server spot-check, double-submit CAS, AES-GCM encryption, CSV escape).
  * Delivers the complete end-to-end live pitch cleanly.
* **Tier 2 — Full Hardening Pack (Layer Immediately After Tier 1 Passes End-to-End):**
  * Optional SEB canonical header middleware, hourly DPDP TTL purge cron, before/during luminance tint-pair liveness, full 18-case security test suite, and the 60-clip multi-volunteer ML benchmark.

---

## 9. 5-Member Parallel Agent Execution Plan, Code Seams & CI Guardrails

To let **5 teammates run 5 AI coding agents in parallel** without schema drift, merge conflicts, or mocked-out security tests, execution follows a strict **frozen-contract, zero-overlap, CI-gated** workflow. Root instructions for every agent live in [`AGENTS.md`](./AGENTS.md).

### 9.1 Milestone 0 — Frozen Foundation Gate (Solo Lead Commit Before Parallel Work)
Before Nisharg, Mitansh, Samiya, or Karan launch feature branches, **Yug** merges one clean foundation commit to `main`:
1. Monorepo scaffold: `pnpm-workspace.yaml`, locked `pnpm-lock.yaml`, strict `tsconfig.base.json`, Vite `server.proxy` + security headers (`COOP`/`COEP`/CSP `connect-src 'self'`).
2. Frozen `packages/shared/**`: all Zod DTOs for all **28 API routes**, `SCORING_CONFIG_V1`, Euler pose math (with synthetic matrix unit tests), 5-point orbital Umeyama warp, and `canonicalJson.ts`.
3. Frozen `apps/api/src/db/schema.ts` (all 13 tables + SQLite WAL pragmas) + `seed.ts`, pre-wired route plugin registrations in `apps/api/src/server.ts`, and empty route shells in `apps/web/src/App.tsx`.
4. The **3 frozen internal code seam contract files** defined in Section 9.2, **plus default local-dev stub implementations** for Seams 1, 2, and 3 (used strictly for independent pre-M1 local development across 5 remote machines — **never** allowed in `tests/security/` or `tests/integration/`).
5. **Remote 5-City Sync & Frontend Unblockers:**
   * `scripts/setup-models.mjs` (`pnpm setup:models`) with `.gitignore`d binary ML weights, SHA-256 verification, and tiny sample test face fixtures so every teammate gets identical models in ~30 seconds.
   * Frozen `apps/web/src/lib/apiClient.ts` (auto-attaches `X-Requested-With: ProctoringClient`, `credentials: 'include'`, and switches cleanly to **Zod-backed Mock Stub Mode (`VITE_USE_MOCK_API=true`)**) so **Samiya & Karan** never drift on CSRF headers and start building/debugging on **Day 2** with zero backend running.
6. GitHub guardrails: `.github/CODEOWNERS` and `.github/workflows/ci.yml` (`ubuntu-latest` x86_64 with native Docker: runs `pnpm setup:models`, typecheck, build, test, and no-mock security check).

> **Frozen Contract Rule:** After M0 merges, feature branches **may not edit** `packages/shared/**`, `apps/api/src/db/schema.ts`, `apps/api/src/contracts/**`, `apps/web/src/contracts/**`, `apps/web/src/lib/apiClient.ts`, `scripts/setup-models.mjs`, or `.github/**`. Contract changes require a small Lead PR approved by **Yug**.

### 9.2 The 3 Frozen Internal Code Seams (Zero Cross-Agent Guessing)

All cross-member calls go strictly through these 3 TypeScript contract files committed in M0:

1. **Seam 1 — Backend Core ↔ Docker Grader & Audit (`apps/api/src/contracts/codingAndAudit.ts`, Yug ↔ Nisharg (`DockerEphemeralRunner`) & Mitansh (`auditChain`)):**
   ```ts
   export interface SampleTestResult {
     id: string;
     stdout: string;
     stderr: string;
     verdict: 'AC' | 'WA' | 'TLE' | 'RE' | 'MLE' | 'ERR';
     runtimeMs: number;
   }

   export interface HiddenGradeResult {
     codingExecutionId: string;
     passedTests: number;
     totalTests: number;
     weightedScore: number;
     verdict: 'AC' | 'WA' | 'TLE' | 'RE' | 'MLE' | 'ERR';
     runtimeMs: number;
     stderrTruncated: string;
   }

   export interface CodeExecutionAdapter {
     runSampleTests(params: {
       attemptId: string;
       questionId: string;
       sourceCode: string;
       sampleTests: Array<{ id: string; stdin: string; expectedStdout: string; comparisonMode: 'EXACT_TRIM' | 'LINE_TRIM' | 'FLOAT_EPS_1E6'; timeLimitMs: number }>;
     }): Promise<SampleTestResult[]>;

     gradeHiddenTests(params: {
       attemptId: string;
       questionId: string;
       sourceCode: string;
       maxMarks: number;
       hiddenTests: Array<{ id: string; stdin: string; expectedStdout: string; comparisonMode: 'EXACT_TRIM' | 'LINE_TRIM' | 'FLOAT_EPS_1E6'; timeLimitMs: number; weight: number }>;
     }): Promise<HiddenGradeResult>;

     recoverStrandedGradingJobs(): Promise<number>;
   }

   export interface AuditActionInput {
     attemptId: string;
     actorId: string;
     actionType: string;
     note?: string;
     marksBefore?: number | null;
     marksAfter?: number | null;
     evidenceSha256List?: string[];
   }

   /** Must execute synchronously inside db.transaction(...).immediate() using canonicalJson. */
   export type AppendAuditActionSync = (input: AuditActionInput) => { id: string; entryHash: string };
   ```

2. **Seam 2 — Backend Core ↔ ML Verifier & Triage (`apps/api/src/contracts/mlAndTriage.ts`, Yug ↔ Nisharg):**
   ```ts
   export interface EnrollmentVerifyResult {
     serverFaceCount: number;
     serverMeanLuma: number;
     erpMatchCosine: number | null;
     enrollmentEmbedding: number[] | null;
     band: 'VERIFIED' | 'LOW_CONFIDENCE_AMBER' | 'MISMATCH_HARD' | 'INVALID_FACE_COUNT';
   }

   export interface SpotCheckVerifyResult {
     serverFaceCount: number;
     serverCosineEnroll: number | null;
     serverCosineErp: number | null;
     livenessDeltaFace: number | null;
     livenessDeltaBg: number | null;
     status: 'PASS' | 'FAIL';
     reasons: string[];
   }

   export interface ServerFaceVerifier {
     verifyEnrollment(params: {
       enrollmentWebp: Buffer;
       erpPhotoPath: string;
     }): Promise<EnrollmentVerifyResult>;

     verifySpotCheck(params: {
       primaryWebp: Buffer;
       tintWebp?: Buffer;
       enrollmentEmbedding: number[];
       erpPhotoPath: string;
       livenessType: 'SILENT_KEYFRAME' | 'SCREEN_LUMINANCE';
     }): Promise<SpotCheckVerifyResult>;
   }

   /** Reads committed SQLite violation_events for attemptId and returns triage decision. */
   export type EvaluateAttemptSync = (attemptId: string) => {
     triageBucket: 'GREEN' | 'AMBER' | 'RED';
     ruleVersion: string;
     riskSummary: Record<string, unknown>;
   };

   /** Shared between Nisharg (storage.ts) and Mitansh (professor.ts / admin.ts). */
   export interface EvidenceStorageService {
     saveEncryptedEvidence(params: {
       attemptId: string;
       eventId?: string | null;
       kind: 'ENROLLMENT' | 'EVENT' | 'SPOT_CHECK';
       priorityRank: number;
       reason: string;
       webpBuffer: Buffer;
       capturedAt: number;
     }): Promise<{ assetId: string; sha256: string; sizeBytes: number }>;

     readDecryptedEvidence(assetId: string): Promise<{ webpBuffer: Buffer; sha256: string; attemptId: string }>;
     verifyEvidenceChecksum(assetId: string): Promise<{ ok: boolean; expectedSha256: string; actualSha256: string | null }>;
     purgeExpiredEvidence(nowMs: number): Promise<{ purgedAssets: number; purgedEmbeddings: number }>;
   }

   /** Shared between Yug (GET /sync) and Nisharg (POST /heartbeat). */
   export interface HeartbeatNonceStore {
     issueNonce(attemptId: string): string;
     getCurrentNonce(attemptId: string): string | null;
     validateAndRotateNonce(attemptId: string, providedNonce: string): { valid: boolean; nextNonce: string | null };
   }
   ```

3. **Seam 3 — Frontend Edge AI ↔ Exam UI (`apps/web/src/contracts/proctoringHook.ts`, Samiya ↔ Karan):**
   ```ts
   import type * as monaco from 'monaco-editor';

   export interface ProctoringHookConfig {
     enabled: boolean;
     codingMode: boolean;
     enrolledDeviceId: string | null;
     enrollmentEmbedding: number[] | null;
     baselineMetrics: { baseYaw: number; basePitch: number; noiseFloorDb: number } | null;
     accommodationFlags: {
       allowScratchPaper: boolean;
       allowScreenReaderBlur: boolean;
       relaxGaze: boolean;
       relaxLipAudio: boolean;
     };
   }

   export interface ProctoringEngineHandle {
     health: {
       workerMode: 'WORKER_WEBGL' | 'WORKER_CPU' | 'MAIN_FALLBACK';
       cameraActive: boolean;
       micActive: boolean;
       fps: number;
       lowLighting: boolean;
       offlineBuffered: number;
     };
     statusBadge: 'OK' | 'WARN' | 'ALERT' | 'RECONNECTING';
     watermarkData: { text: string; active: boolean };
     activeSpotCheck: { nonce: string; livenessType: 'SILENT_KEYFRAME' | 'SCREEN_LUMINANCE'; deadlineMs: number; tintRgb?: [number, number, number] } | null;
     registerMonacoEditor: (editor: monaco.editor.IStandaloneCodeEditor | null) => void;
     flushNow: () => Promise<void>;
   }

   export type UseProctoringEngine = (
     attemptId: string | null,
     config: ProctoringHookConfig,
   ) => ProctoringEngineHandle;
   ```

### 9.3 Zero-Overlap 5-Member File Ownership & Per-Owner Test Matrix

Every member works strictly on branch `feat/<name>-m<n>-<slug>` and edits **only** their write-allowed paths (plus co-located `*.test.ts` / `*.spec.ts` files inside those directories). All **18 security tests** (`#1`–`#18` in Phase 8) are split into **5 separate files** and assigned **exactly once** (keeping Mitansh's 4 GB RAM laptop completely Docker-free).

| Member | Role & Branch Pattern | Write-Allowed Folders / Files (Strict, Zero Overlap) | Assigned Deliverables (M0–M3) | Owned Test Suites & Security Test IDs |
| :--- | :--- | :--- | :--- | :--- |
| **Yug** | **Backend Lead — Foundation, Auth, Exam Core, Spike C & E2E Gate**<br>`feat/yug-m<n>-<slug>` | `packages/shared/**`, `apps/api/src/db/**`, `apps/api/src/server.ts`, `apps/api/src/plugins/security.ts`, `apps/api/src/routes/auth.ts`, `apps/api/src/routes/erp.ts`, `apps/api/src/routes/attemptCore.ts`, `apps/api/src/services/autoSubmitSweeper.ts`, `apps/api/src/contracts/**`, `apps/web/src/contracts/**`, `apps/web/src/lib/apiClient.ts`, `apps/web/src/App.tsx` (shells only), `scripts/setup-models.mjs`, `docker/py-grader/**` (M0 Spike C `#5` baseline only), `tests/security/yug.auth-core.spec.ts`, `tests/integration/**`, `.github/**` | M0 frozen foundation + `pnpm setup:models` + frozen `apiClient.ts` + dev seam stubs + CI/CODEOWNERS + Spike C (`#5` Docker-on-Windows flags, base `Dockerfile`/`harness.py`, WSL2 RAM check); Argon2id login, single-session lock, CSRF/Origin/Helmet/rate-limit, RBAC guards, optional SEB middleware; `consent`, `questions`, `sync`, `answers`, `beacon-flush`, atomic inline-answer `submit`, `result`, `appeal`, 15s auto-submit sweeper; cross-boundary E2E gate | `packages/shared` Euler/Umeyama/canonicalJson unit tests + `tests/integration/docker-spike.spec.ts` + **`yug.auth-core.spec.ts` (#1, #2, #3, #10, #11, #15, #16)** + un-mocked `tests/integration/vertical-slice.spec.ts` |
| **Nisharg** | **Backend ML, Telemetry, Evidence, DPDP & Docker Runner**<br>`feat/nisharg-m<n>-<slug>` | `apps/api/src/services/serverFaceVerifier.ts`, `apps/api/src/services/storage.ts`, `apps/api/src/services/spotCheckScheduler.ts`, `apps/api/src/services/triageEvaluator.ts`, `apps/api/src/services/dpdpPurgeCron.ts`, `apps/api/src/routes/proctoring.ts`, `apps/api/src/services/codeRunner/**`, `docker/py-grader/**` (M1 refinements after `#5` merges), `bench/verifySfaceParity.ts`, `tests/security/nisharg.ml-dpdp.spec.ts`, `tests/security/nisharg.docker-isolation.spec.ts` | YuNet 12-tensor raw ONNX decoder + NMS + SFace INT8 + on-the-fly ERP match + `serverMeanLuma`; `enroll` (3-band ERP), synchronous SQLite WAL `heartbeat` (2-nonce `HeartbeatNonceStore` + 10s cohort ring), `spot-check` (same-session enrollment match + luminance tint pair), AES-256-GCM `EvidenceStorageService`, `triageEvaluator`, hourly DPDP TTL purge cron; hardened `DockerEphemeralRunner` (`#24`, implementing Seam 1 `CodeExecutionAdapter`, no `expectedStdout` in container, dynamic `--ulimit cpu`, trusted host scoring, `GRADING` crash recovery) | Phase 0 raw-frame cross-pipeline parity (`bench/verifySfaceParity.ts`) + real ERP photo calibration + `triageEvaluator` (15+ edge cases) + Docker isolation & multi-TLE partial-credit suite + **`nisharg.ml-dpdp.spec.ts` (#6, #7, #8, #9, #12, #18)** + **`nisharg.docker-isolation.spec.ts` (#4, #5)** |
| **Mitansh** | **Backend Coding Route, Professor APIs & Audit (4 GB RAM, No Docker)**<br>`feat/mitansh-m<n>-<slug>` | `apps/api/src/services/auditChain.ts`, `apps/api/src/routes/coding.ts`, `apps/api/src/routes/professor.ts`, `apps/api/src/routes/admin.ts`, `docs/lti-integration-contract.md`, `tests/security/mitansh.docker-audit.spec.ts` | `run-sample` route (consuming frozen Seam 1 `CodeExecutionAdapter`), all Professor routes (`exams`, `questions`, `accommodations`, `triage`, `finalize`, `evidence-card`, `evidence/:assetId`, `decision`, `export.csv`), per-attempt `auditChain` + `/audit-verify/:attemptId`, LTI 1.3 spec | Audit chain tamper suite + pure-Node CSV/encryption tests + **`mitansh.docker-audit.spec.ts` (#14, #17)** |
| **Samiya** | **Frontend Edge AI, Silero VAD & Anti-Cheat**<br>`feat/samiya-m<n>-<slug>` | `apps/web/src/workers/**`, `apps/web/src/proctoring/**`, `apps/web/src/pages/PreExamCheck.tsx`, `apps/web/src/pages/Benchmark.tsx`, `bench/runBenchmark.ts`, `bench/report.md` | `vision.worker.ts` (MediaPipe + `MAIN_FALLBACK`, orbital Umeyama + SFace WASM, Euler pose, sequence-autocorrelation dHash + raw MAD), Silero VAD (`audioVad.ts` + lip fusion), `softwareMonitor.ts` (fullscreen/Esc, Wake Lock, Worker heartbeat, Bluetooth mic fallback, `MutationObserver` watermark, `onDidPaste` + Undo/Redo/Format guard), `eventAggregator`, `snapshotManager`, `IndexedDB`/`sync`/`sendBeacon` (via frozen `apiClient.ts`), `PreExamCheck`, `/benchmark`, 60-clip benchmark harness | Worker/proctoring unit tests (dHash autocorrelation, priority ring eviction, aggregator, Monaco paste vs. Undo/Redo/Format) + 15-min laptop soak + 60-clip multi-volunteer benchmark (95% Wilson CIs) |
| **Karan** | **Frontend Design System, Exam UI & Professor UI**<br>`feat/karan-m<n>-<slug>` | `apps/web/src/components/**`, `apps/web/src/pages/ErpStudentHome.tsx`, `apps/web/src/pages/ExamConsent.tsx`, `apps/web/src/pages/ExamWorkspace.tsx`, `apps/web/src/pages/StudentAppealView.tsx`, `apps/web/src/pages/Professor*.tsx`, `apps/web/src/styles/**`, `tests/security/karan.xss-ui.spec.ts` | Editorial Neubrutalism UI kit (Tailwind + Lucide, zero emojis, `1280×650` `100dvh`), Mock ERP, DPDP `<18` consent gate, `QuestionPane` (DOMPurify Markdown, deterministic option shuffle), `CodingWorkspace` (local Vite Monaco + `/run-sample` console consuming Seam 3 & frozen `apiClient.ts`), Student Appeal view, Professor Exam Setup, 95/5 Triage + Bulk Finalize + CSV export, 15-Second Evidence Card modal | Component + Playwright UI tests (`1280×650` DPI clipping check, DOMPurify XSS neutralization) + **`karan.xss-ui.spec.ts` (#13)** + full mock-mode UI flow smoke test |

**Security Test Coverage Audit (18 / 18, Zero Overlap):**
* **Yug (7):** `#1`, `#2`, `#3`, `#10`, `#11`, `#15`, `#16`
* **Nisharg (8):** `#4`, `#5` (`nisharg.docker-isolation.spec.ts`) + `#6`, `#7`, `#8`, `#9`, `#12`, `#18` (`nisharg.ml-dpdp.spec.ts`)
* **Mitansh (2, pure Node/SQLite):** `#14`, `#17`
* **Karan (1):** `#13`
* **Samiya:** ML/Audio/Anti-Cheat unit suites + 15-min soak + 60-clip multi-volunteer benchmark

### 9.4 Milestone Integration Cadence (No Big-Bang Merge)

| Milestone | Target | Exit Gate on `main` |
| :--- | :--- | :--- |
| **M0 — Frozen Foundation & Kill-Risk Spikes** | Days 1–2 | **Yug** merges scaffold + frozen `packages/shared` + `db/schema.ts` + 3 seams + mock stubs + CI/CODEOWNERS + Spike C (`#5` Docker-on-Windows flags, base `Dockerfile`/`harness.py`, WSL2 RAM check — taken over for Mitansh's 4 GB RAM laptop). Parallel spikes pass: **Nisharg** (YuNet 12-tensor + raw-frame SFace parity + real ERP photo test), **Samiya** (MediaPipe Vite worker on Windows). |
| **M1 — Thin Vertical Slice** | End of Week 1 | First real integration merge across all 5 members: `tests/integration/vertical-slice.spec.ts` passes **un-mocked** end-to-end (`Login -> Consent -> Enroll -> 1 MCQ + 1 Coding -> /run-sample -> Submit/Docker Grade -> Evidence Card -> Finalize`). |
| **M2 — Full Tier-1 Grant-Demo MVP** | End of Week 2 | Full proctoring workers, Silero VAD, spot-checks, watermark, `onDidPaste` guards, `IndexedDB`/`sync`/`sendBeacon`, appeals, Professor dashboard, and all Tier-1 security tests green on CI. |
| **M3 — Tier-2 Hardening & Live Pitch Ready** | Week 3 | Optional SEB middleware, before/during luminance tint-pair liveness, hourly DPDP TTL purge cron, **18 / 18** security tests passing, and `bench/report.md` (60 clips, `>= 6` volunteers, 95% Wilson CIs) committed. |

### 9.5 GitHub Branch Protection, `.github/CODEOWNERS` & Automated CI Guardrails

* **Branch Protection on `main`:** Zero direct pushes; require Pull Request + green CI status checks + 1 review.
* **`.github/CODEOWNERS`:** Require **Yug**'s review on any change to:
  * `/packages/shared/`
  * `/apps/api/src/db/schema.ts`
  * `/apps/api/src/contracts/`
  * `/apps/web/src/contracts/`
  * `/apps/web/src/lib/apiClient.ts`
  * `/scripts/setup-models.mjs`
  * `/.github/`
  * `/AGENTS.md`
* **CI Workflow (`.github/workflows/ci.yml` on `ubuntu-latest` x86_64 with native Docker) — Blocks PR Merge If Any Check Fails:**
  1. `pnpm install --frozen-lockfile`
  2. `pnpm setup:models`
  3. `pnpm typecheck`
  4. `pnpm build`
  5. `pnpm test` (unit + owner-assigned suites)
  6. **Automated No-Mock Security Gate:** Fails immediately if any file under `tests/security/` or `tests/integration/` imports/calls `vi.mock`, `jest.mock`, or stub wrappers for `better-sqlite3`, `onnxruntime-node`, `child_process`, or `docker`.
  7. **Cross-Boundary E2E Gate (Active M1+):** Runs `tests/integration/vertical-slice.spec.ts` against real Fastify + SQLite + ONNX + Docker + Playwright on every PR targeting `main`.

### 9.6 Copy-Paste Prompt for Every Teammate's Coding Agent

Each teammate opens their branch and sends this exact starter prompt:

```text
I am <Yug | Nisharg | Mitansh | Samiya | Karan>, working on Milestone <M0 | M1 | M2 | M3>.
Read AGENTS.md and Section 9 of part1_prototype_implementation_plan.md first.
Stay strictly inside my write-allowed folders, consume the frozen contracts in
packages/shared and contracts/ without modifying them, never mock better-sqlite3 /
onnxruntime-node / docker in security or integration tests, and run all of my
assigned checks and tests before reporting ready for PR.
```
