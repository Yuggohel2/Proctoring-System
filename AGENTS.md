# AGENTS.md — 5-Member Parallel Coding Agent Rules

**Source of Truth:** Always read [`part1_prototype_implementation_plan.md`](./part1_prototype_implementation_plan.md) before writing code. Do not invent field names, routes, thresholds, or packages that contradict it.

## 1. Identity & Scope Gate (First Step of Every Task)
Before editing any file, confirm:
1. **Sync from GitHub first:** Before reading the plan or starting any task, run `git fetch origin main` and `git pull --rebase origin main` so you always read the latest `part1_prototype_implementation_plan.md`, `AGENTS.md`, and frozen contracts directly from GitHub (never use stale or manually pasted copies).
2. **Which team member you represent:** `Yug`, `Nisharg`, `Mitansh`, `Samiya`, or `Karan`.
3. **Which milestone you are executing:** `M0`, `M1`, `M2`, or `M3`.
4. **Current Git branch:** Must be `feat/<name>-m<n>-<slug>` branched from `main`. **Never push directly to `main`.**

If the user did not specify their name or milestone, **ask before editing files**.

## 2. Frozen Files (Read-Only for Feature Branches)
Do **not** modify these paths unless you are **Yug** working on a dedicated Lead contract PR:
- `packages/shared/**`
- `apps/api/src/db/schema.ts`
- `apps/api/src/contracts/**`
- `apps/web/src/contracts/**`
- `apps/web/src/lib/apiClient.ts`
- `scripts/setup-models.mjs`
- `.github/**`
- `AGENTS.md`
- `part1_prototype_implementation_plan.md`

For independent 5-city local development before M1 merges:
- Run `pnpm install && pnpm setup:models` once after cloning to fetch identical SHA-256-verified ML weights and sample face fixtures.
- M0 ships default dev stubs for Seams 1–3 (local dev only — **never** allowed in `tests/security/**` or `tests/integration/**`).
- Frontend developers (**Samiya**, **Karan**) build against the Zod-backed mock stub mode (`VITE_USE_MOCK_API=true`) and consume Seam 3 (`apps/web/src/contracts/proctoringHook.ts`) + frozen `apps/web/src/lib/apiClient.ts`.

## 3. Write-Allowed Folders & Assigned Tests (Zero Overlap)

Every member may also create co-located `*.test.ts` / `*.spec.ts` files inside their own write-allowed directories. Security tests are split into **5 separate files** to prevent merge conflicts and keep Mitansh's 4 GB RAM machine Docker-free.

| Member | Write-Allowed Paths | Assigned Test Suites & Security Tests |
| :--- | :--- | :--- |
| **Yug** (Backend Lead) | `packages/shared/**`, `apps/api/src/db/**`, `apps/api/src/server.ts`, `apps/api/src/plugins/security.ts`, `apps/api/src/routes/auth.ts`, `apps/api/src/routes/erp.ts`, `apps/api/src/routes/attemptCore.ts`, `apps/api/src/services/autoSubmitSweeper.ts`, `apps/api/src/contracts/**`, `apps/web/src/contracts/**`, `apps/web/src/lib/apiClient.ts`, `apps/web/src/App.tsx` (shells only), `scripts/setup-models.mjs`, `docker/py-grader/**` (M0 Spike C `#5` baseline only), `tests/security/yug.auth-core.spec.ts`, `tests/integration/**`, `.github/**` | Shared Euler/Umeyama/canonicalJson unit tests; M0 Spike C (`tests/integration/docker-spike.spec.ts`); **`yug.auth-core.spec.ts` (#1, #2, #3, #10, #11, #15, #16)**; un-mocked `tests/integration/vertical-slice.spec.ts` |
| **Nisharg** (Backend ML, DPDP & Docker Runner) | `apps/api/src/services/serverFaceVerifier.ts`, `apps/api/src/services/storage.ts`, `apps/api/src/services/spotCheckScheduler.ts`, `apps/api/src/services/triageEvaluator.ts`, `apps/api/src/services/dpdpPurgeCron.ts`, `apps/api/src/routes/proctoring.ts`, `apps/api/src/services/codeRunner/**`, `docker/py-grader/**` (M1 refinements after `#5` merges), `bench/verifySfaceParity.ts`, `tests/security/nisharg.ml-dpdp.spec.ts`, `tests/security/nisharg.docker-isolation.spec.ts` | Phase 0 raw-frame cross-pipeline SFace parity (`bench/verifySfaceParity.ts`); `triageEvaluator` (15+ edge cases); Docker isolation & multi-TLE partial-credit suite; **`nisharg.ml-dpdp.spec.ts` (#6, #7, #8, #9, #12, #18)**; **`nisharg.docker-isolation.spec.ts` (#4, #5)** |
| **Mitansh** (Backend Coding Route, Professor APIs & Audit — 4 GB RAM, No Docker) | `apps/api/src/services/auditChain.ts`, `apps/api/src/routes/coding.ts`, `apps/api/src/routes/professor.ts`, `apps/api/src/routes/admin.ts`, `docs/lti-integration-contract.md`, `tests/security/mitansh.docker-audit.spec.ts` | Audit chain tamper suite; pure-Node CSV/encryption tests; **`mitansh.docker-audit.spec.ts` (#14, #17)** |
| **Samiya** (Frontend Edge AI) | `apps/web/src/workers/**`, `apps/web/src/proctoring/**`, `apps/web/src/pages/PreExamCheck.tsx`, `apps/web/src/pages/Benchmark.tsx`, `bench/runBenchmark.ts`, `bench/report.md` | Worker/dHash autocorrelation, priority ring eviction, aggregator, Monaco paste vs. Undo/Redo/Format unit tests; 15-min soak; 60-clip benchmark |
| **Karan** (Frontend UI) | `apps/web/src/components/**`, `apps/web/src/pages/ErpStudentHome.tsx`, `apps/web/src/pages/ExamConsent.tsx`, `apps/web/src/pages/ExamWorkspace.tsx`, `apps/web/src/pages/StudentAppealView.tsx`, `apps/web/src/pages/Professor*.tsx`, `apps/web/src/styles/**`, `tests/security/karan.xss-ui.spec.ts` | Component + Playwright UI tests (`1280×650` DPI clipping check, DOMPurify XSS); **`karan.xss-ui.spec.ts` (#13)**; mock-mode UI E2E flow smoke test |

If a task requires editing a file outside your write-allowed paths, **stop and report it** instead of editing it.

## 4. Non-Negotiable Engineering & Security Rules
- **No UI Emojis:** Use **Lucide React** vector icons only for buttons, badges, cards, menus, and controls.
- **Same-Origin `/api/*` Only:** Never hardcode `http://localhost:3001` in frontend code. Keep CSP `connect-src 'self'` and `frame-src 'none'`.
- **Use Frozen `apiClient.ts`:** All frontend API calls go through `apps/web/src/lib/apiClient.ts` (never raw ad-hoc `fetch` that skips `X-Requested-With: ProctoringClient`, `credentials: 'include'`, or `VITE_USE_MOCK_API`).
- **JSON Base64 WebP Uploads Only:** `/enroll`, `/spot-check`, and `/evidence` use Zod-validated JSON base64 WebP (`frameWebpBase64` / `{ primaryWebpBase64, tintWebpBase64? }`, decoded `<= 51_200` raw bytes + `RIFF....WEBP` magic bytes) — never `@fastify/multipart`.
- **6 Active `attempts.status` States Only:** `'CONSENTED' | 'IN_PROGRESS' | 'GRADING' | 'GRADED' | 'REVIEWED' | 'FINALIZED'`.
- **Self-Hosted Deployment Target (Yug's Device + Caddy, Never Vercel):** Keep all runtime assumptions compatible with single-host Node + SQLite WAL + native Docker + Caddy reverse proxy (LAN via `mkcert` or remote HTTPS via one `cloudflared` tunnel).
- **No Pyodide & No YAMNet in Part-1:** Sample/hidden Python runs strictly via `DockerEphemeralRunner`; audio VAD uses Silero VAD (`silero_vad.onnx`) inside `onnxruntime-web`.
- **Docker Grader Boundary:** Never pass `expectedStdout` or test weights into the Docker container. Use `execFile('docker', args)` (never `exec()`), isolated `/tmp/run_<id>`, read-only `0444` `solution.py`, `start_new_session=True`, `os.killpg`, and dynamic `--ulimit cpu`.
- **Zero Permanent Biometrics in `users`:** Never store `erpEmbeddingJson` on `users`; compute ERP embeddings on-the-fly during enrollment and purge `attempts.enrollmentEmbeddingJson` 24h post-`FINALIZED`.
- **No 60s RAM Heartbeat Buffer:** Commit heartbeat `violation_events` synchronously in a single `better-sqlite3` WAL transaction per `POST /heartbeat`.
- **Server-Side Liveness:** Always compute `serverMeanLuma` from the decoded enrollment WebP; never trust client-reported `meanLuma`.
- **ML Math Precision:** Use intrinsic `R_y * R_x * R_z` Euler extraction (`-R[1][2]`, `atan2(R[0][2], R[2][2])`, `atan2(R[1][0], R[1][1])`) and orbital eye-corner midpoints (`midpoint(33, 133)`, `midpoint(362, 263)`) with `eye0.x < eye1.x` invariant — never iris centers `468`/`473` for Umeyama alignment.
- **No Mocking Critical Boundaries:** In `tests/security/**` and `tests/integration/**`, **never** mock `better-sqlite3`, `onnxruntime-node`, `child_process`, or `docker`. CI fails PRs that violate this rule.

## 5. Pre-PR Verification Checklist
On first clone run `pnpm install && pnpm setup:models`. Before starting each new task run `git pull --rebase origin main`. Before telling your teammate their slice is ready to push, run:
```bash
pnpm typecheck
pnpm build
pnpm test
```
Plus your member-specific tests and assigned Security Test IDs from Section 3. GitHub Actions runs on `ubuntu-latest` (x86_64 with native Docker) and executes `pnpm setup:models` before tests. Report exact command outputs honestly — never claim a test passed if it was skipped or mocked.
- **Lead-Only Approval & Merge Gate:** Every file in this repository is protected by `* @Yuggohel2` in `.github/CODEOWNERS`. Never close and reopen a PR to bypass `CHANGES_REQUESTED`, never treat bot approvals (`coderabbitai`) as sign-off, and wait for Yug to review, approve, and merge.

### Milestone Issue Lookup Table (Always Include `Closes #<number>` in PR Body)
When opening a Pull Request, **ALWAYS** include `Closes #<issue-number>` from this table in the PR description so the live GitHub & Discord status board marks your step done and automatically unlocks downstream tasks on merge:

| Member | M0 | M1 | M2 | M3 |
| :--- | :--- | :--- | :--- | :--- |
| **Yug** | `#3` (Done) · `Spike C` `#5` | `M1a` `#7` (Done) · `M1b` `#13` | `#14` | `#21` |
| **Nisharg** | `#4` (Done) | `#8` (Done) · `Parity` `#12` · `Docker` `#24` | `#15` (Done) | `#19` (Done) |
| **Mitansh** | — (4 GB safe) | `#9` (Ready, pure Node/SQLite) | `#16` (`#14, #17`) | — |
| **Samiya** | `#6` | `#10` · `Parity` `#12` | `#17` | `#20` |
| **Karan** | — | `#11` | `#18` | — |
