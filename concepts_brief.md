# Two-Plan Online Exam Proctoring System Prototype

* **Author:** Gohel Yug, Nisharg Panchal
* **Date:** 2026-12-15

## Overview

This brief defines two distinct, near-zero-cost (`$0` target) browser-first online exam proctoring prototypes designed for a mentor pitch: **Plan 1 (Fully Autonomous AI Review)** and **Plan 2 (Live Invigilator with 3-Tier Escalation)**. Both target university exams for adult students (>18, with an institutional check for early-entry minors) and share a common exam delivery, authentication, browser telemetry, and client-side edge AI foundation.

The core design decision is separating **deterrence and auditable evidence** from impossible guarantees. A web browser cannot stop an adversarial student from using a phone out of frame, a virtual webcam, or OS-level tools. Both plans therefore treat client-side AI and browser checks strictly as untrusted anomaly sensors feeding server-side scoring and evidence capture, rather than claiming tamper-proof OS enforcement.

* **Plan 1 (Fully Autonomous AI):** Eliminates live invigilators and all WebRTC/TURN infrastructure. After the exam ends, the server produces a weighted, explainable per-category violation ledger and advisory integrity score, paired with optional severity-prioritized WebP snapshots for human review. Plan 1 never disqualifies a student automatically.
* **Plan 2 (Live Invigilator 3-Tier):** Supports one invigilator monitoring ~30 concurrent students with zero video feeds shown by default. A real-time hysteresis trigger escalates only the highest-risk students into capped low-bitrate (360p) live WebRTC video slots using free STUN and Cloudflare Realtime SFU/TURN, paired with accessible warning controls and a bounded Level 3 session freeze and evidence vault.

---

## Plan 1 vs. Plan 2 Architecture & Risk Resolution

### Side-by-Side Mentor Pitch Comparison

| Dimension | Plan 1: Fully Autonomous AI | Plan 2: Live Invigilator (3-Tier Escalation) |
| :--- | :--- | :--- |
| **Target Use Case** | Low/medium-stakes quizzes, async review, zero live staff | High-stakes proctored exams, 1 invigilator per ~30 students |
| **Live Infrastructure** | HTTP/WebSocket telemetry + small image storage only (`$0`) | Signaling WebSocket + WebRTC SFU/TURN (Cloudflare Realtime 1 TB/mo free tier) |
| **Scoring Engine** | `BatchAdvisoryEvaluator`: cumulative post-exam breakdown (`0–100` + per-category counts) | `StreamingHysteresisEvaluator`: real-time sliding window + cooldowns (plus batch score at end) |
| **Enforcement Model** | Strictly advisory for host review; zero automated penalties | Tier 1 (Edge AI) -> Tier 2 (Silent 360p slot + accessible warning) -> Tier 3 (Freeze + evidence vault) |
| **Media Overhead** | Camera only; capped event-triggered WebP frames (max 8–10) | Camera + upfront audio unlock/mic permission + 360p WebRTC + rolling pre-incident buffer |
| **Failure Mode Risk** | Advisory score bias; snapshot cap exhaustion if poorly ordered | TURN exhaustion on campus NATs; false-positive mid-exam freezes; invigilator overload |

### Explicit Resolution of Core Architectural Risks

1. **Browser Limits vs. OS Lockdown:** A standard browser link cannot block `Alt+Tab`, second monitors, virtual machines, or phones. Both plans frame browser controls (`fullscreenchange`, `visibilitychange`, `blur`, clipboard/context-menu blocking, active question masking on focus loss) as deterrence and telemetry. When OS lockdown is required, Safe Exam Browser (SEB) is offered as an isolated deployment profile—never as a hidden requirement inside the default flow—with mandatory server-side cryptographic header validation (`X-SafeExamBrowser-ConfigKeyHash` and `X-SafeExamBrowser-RequestHash`), because client User-Agent checks are trivial to spoof.
2. **Client-Side Score Tampering:** Because a student controls the browser runtime, the client never computes or submits final integrity scores. The client streams compact, sequenced `ViolationEvent` heartbeats (`attemptId`, monotonic `seq`, `ruleVersion`, runtime health metrics). The server computes all scores and flags missing heartbeats, dead Web Workers, or suspicious camera-state drops (`MediaStreamTrack.readyState`, frame hash stagnation, or failed server-issued physical liveness prompts) as server-side anomalies.
3. **False-Positive Floods & Calibration:** Continuous 30 FPS vision drains battery and floods hosts with noise from glasses glare, dark rooms, posture shifts, or reading aloud. Both plans throttle MediaPipe `FaceLandmarker` (`numFaces >= 2`) to 1–2 FPS idle / 5 FPS on motion, run INT8 identity verification every 10–15 seconds (and on tab re-entry) with a 5-point affine warp, normalize lighting in software (canvas luminance normalization), and calibrate a 60-second baseline envelope per student. Plan 2 adds exam-wide correlation dampening (suppressing mass escalation if >30% of students drop simultaneously during a campus Wi-Fi hiccup).
4. **Bare-Score Defensibility (Snapshots On/Off):** A standalone `0–100` number cannot defend a grade penalty in an appeal. Both plans always persist a timestamped per-category violation ledger (`start_ts`, `end_ts`, `duration_ms`, raw feature values like cosine similarity or yaw degrees). In Plan 1, capped WebP snapshots (8–10 frames, ~15–25 KB each) are recommended on by default and use **severity-priority replacement** rather than first-in-first-out, ensuring a late identity mismatch overwrites an early minor gaze shift.
5. **Dual Scoring Split (Plan 1 vs. Plan 2):** One formula cannot drive both real-time triage and post-exam review. Both plans emit the same canonical `ViolationEvent` stream from the Shared Core, consumed by two independent evaluators: `BatchAdvisoryEvaluator` (Plan 1 cumulative report, also run at exam end in Plan 2 for non-escalated students) and `StreamingHysteresisEvaluator` (Plan 2 real-time `T_enter` / `T_exit` + cooldown state machine).
6. **WebRTC Fan-In & Free-Tier TURN Walls (Plan 2):** Direct peer-to-peer mesh to one invigilator saturates CPU/bandwidth, and Metered's 500 MB/month free tier exhausts within one test exam under symmetric campus NATs. Plan 2 routes streams through **Cloudflare Realtime SFU/TURN** (1,000 GB/month free shared egress + free STUN), caps active 360p video slots to 3–4 concurrent streams per invigilator with priority preemption, pre-warms signaling/permissions upfront, and automatically degrades to Plan 1 WebP bursts over WebSocket/HTTPS if TURN quota approaches limits or UDP/TCP relay fails.
7. **"Covert" Escalation vs. Consent & Accessibility:** A student inspecting network traffic or browser internals can detect a sudden +500 kbps WebRTC uplink. Both plans present plan-specific, plain-English disclosure upfront (Plan 2 explicitly states live audio/video may activate without a mid-exam popup). Furthermore, 1-to-1 voice warnings in Level 2 are always paired with an accessible on-screen acknowledgment modal (for deaf/hard-of-hearing students or muted laptops), while suppressing lip/gaze flags during active invigilator communication.
8. **Mark-Deduction Ownership & Boundary Separation:** Direct mark mutation from a live proctoring screen tightly couples proctoring to grading and creates disputes if a TA acts unilaterally. The host control plane is split into `ExamHostModule` (exam creation, roster allowlist, accommodation profiles, post-exam grade resolution; shared by both plans) and `LiveProctorModule` (Plan 2 live queue, WebRTC slots, freeze controls). Live invigilators emit timestamped `ProctorPenaltyRecommendation` records bound to evidence; final mark deductions require host review and include a student appeal view.
9. **Shared-Core Reuse Without Premature Coupling:** Building Plan 1 first remains clean if raw telemetry ingestion, `ExamSessionStateMachine` (`Enrolled -> Active -> Frozen -> Submitted`), and media capture adapters (`SnapshotAdapter` vs. `WebRTCAndRingBufferAdapter`) are separated behind clean interfaces from day one.

---

## Analysis

### Goldfish Reviewer Status

| Reviewer | Lens | Status |
| :--- | :--- | :--- |
| `egm-design` | System Architecture, Security & Cost Scaling | completed |
| `egm-codebase-details` | Browser APIs, ML Runtimes, SEB & Observability | completed |
| `egm-zoom-out` | Skeptical Architect / YAGNI & Minimization | completed |
| `egm-comprehension` | UX, Fairness, Accessibility & Consent | completed |
| `egm-implementation-readiness` | Schemas, Thresholds, State Machines & Build Order | completed |
| `egm-structural` | Module Boundaries & Plan 1 -> Plan 2 Consistency | completed |
| `egm-inventive-catalyst` | TRIZ Contradictions & Inventive Transforms | completed |

### Deduplicated Critique Across Lenses (Lead Objections First)

#### Blockers That Must Be Resolved Before Implementation

1. **Google OAuth + Safe Exam Browser (SEB) + `COOP/COEP` Collision (`egm-design`, `egm-codebase-details`, `egm-comprehension`)**
   * *Flaw:* Google blocks OAuth inside SEB's embedded WebViews (`403 disallowed_useragent`). Meanwhile, multi-threaded WASM SIMD in `onnxruntime-web` requires `SharedArrayBuffer` (`Cross-Origin-Opener-Policy: same-origin` + `Cross-Origin-Embedder-Policy: require-corp`), which breaks Google OAuth popups via `window.opener` isolation and blocks cross-origin CDN/WebRTC assets.
   * *Resolution:* Run Google OAuth in the standard browser first (using `ux_mode: 'redirect'` or isolating COOP/COEP strictly to the `/exam` route), then pass a short-lived single-use launch token into SEB via a `sebs://` deep link—or use a simple join code + roster allowlist for the non-SEB prototype demo. Normalize reverse-proxy URLs when validating `X-SafeExamBrowser-ConfigKeyHash` and `RequestHash`.

2. **Client-Trust Paradox & Virtual Camera Bypass (`egm-design`, `egm-zoom-out`, `egm-inventive-catalyst`)**
   * *Flaw:* Even when the server calculates scores, all raw signals (face count, embeddings, focus events, liveness) originate in student-controlled JavaScript. OBS Virtual Camera, `v4l2loopback`, or patched `getUserMedia` scripts can replay a blinking loop or replay a captured 512-d embedding vector every 15 seconds.
   * *Resolution:* Never let the client submit trust decisions or unverified embedding vectors alone. Either compute embeddings server-side on periodic compressed keyframes for high-stakes exams, or use server-issued unpredictable physical liveness prompts (brief screen color/luminance shift or timed micro-prompt) that couple the physical room light to the camera feed. Explicitly state in the mentor pitch that browser proctoring deters casual cheating, not hardware/secondary-phone adversarial setups.

3. **Unsafe Automated Level 3 Exam Lockouts & Timer/Unfreeze Ambiguity (`egm-design`, `egm-comprehension`, `egm-implementation-readiness`, `egm-structural`)**
   * *Flaw:* Automatically freezing an exam on noisy single-webcam triggers (roommate walking past, dim backlighting, OS notification exiting fullscreen, screen reader focus changes) creates severe false-positive lockouts. Moreover, Plan 2 currently blurs Level 2 ("silent" escalation yet allows live voice warnings and disqualification) and Level 3 (session freeze + evidence vault), leaving timer behavior, unfreeze queues, and accommodation exemptions undefined.
   * *Resolution:* Restrict Level 2 strictly to passive observation + non-destructive, accessible warnings (modal + audio). Move all terminal/destructive actions (freeze, disqualify, mandatory evidence lock) into Level 3, and **prohibit fully automated Level 3 lockouts from single-modality AI triggers**. Automated high-risk events trigger a 15-second self-resolution/re-verification pause or enter the invigilator's confirmation queue with timer pause and time-compensation logic; only the invigilator (or unrecoverable anti-tamper breaches after grace) issues a hard freeze.

4. **Undefined Implementation Constants, Schemas & `$0` Write Amplification (`egm-implementation-readiness`, `egm-design`, `egm-codebase-details`)**
   * *Flaw:* An engineer cannot write code without concrete thresholds (`T_enter`, `T_exit`, cooldowns, cosine similarity cutoffs, head yaw/pitch degrees, interval aggregation windows), database schemas, or worker threading specs. Worse, 300 students sending 5-second heartbeats directly to a free-tier database generates 60 writes/sec (~216,000 writes/hour), exhausting Supabase/Firebase free quotas immediately.
   * *Resolution:* Buffer live heartbeats and sliding windows in server memory (or free-tier Upstash Redis / single Node/Go WebSocket process) and flush aggregated violation summaries to persistent DB every 60 seconds or on state transitions. Define concrete thresholds, Web Worker `OffscreenCanvas` execution (calling `ImageBitmap.close()` every tick to prevent GPU leaks), and explicit 5-point landmark affine alignment before `onnxruntime-web` inference (fixing the `numFaces: 1` default in MediaPipe and checking exact 128-d vs. 512-d ONNX output shapes).

5. **Scope & Runtime Bloat Risk on Prototype Timeline (`egm-zoom-out`, `egm-codebase-details`)**
   * *Flaw:* Building two full plans, two ML runtimes (`@mediapipe/tasks-vision` + `onnxruntime-web`), WebRTC SFU/TURN, SEB key verification, OAuth, and a custom exam engine at once risks delivering an unstable demo.
   * *Resolution:* Execute in strict stages: benchmark MediaPipe + ONNX + WebP capture on a low-end laptop first (`inferenceP95Ms`, `webglcontextlost` fallback), ship Plan 1 end-to-end with a clean `ProctoringEvent` + `RiskEvaluator` contract, and add Plan 2's WebRTC/Level 3 layer only after Plan 1 thresholds are calibrated—or present Plan 1's simplified 1-runtime variant (`FaceLandmarker` only, human visual check against enrollment photo) as the immediate MVP fallback if the mentor wants faster delivery.

#### Major Operational & UX Gaps

* **Rolling Clip Corruption & Loss on Tab Close (`egm-codebase-details`, `egm-comprehension`, `egm-inventive-catalyst`):** A naive circular buffer of `MediaRecorder` chunks produces unplayable `.webm` files because only chunk 0 contains the EBML initialization header, and closing the tab before Level 3 upload loses the clip. Fix by rotating discrete self-contained 10-second `MediaRecorder` segments (or caching the EBML header) and flushing via `sendBeacon`/WebSocket prior to locking the UI, backed by immediate WebP keyframe uploads on high-risk triggers.
* **Network Drop vs. Tampering Distinction (`egm-comprehension`, `egm-implementation-readiness`, `egm-codebase-details`):** Dorm Wi-Fi drops, USB webcam jiggles, and GPU context loss look identical to worker tampering without client diagnostic telemetry (`ortProvider`, `mediapipeDelegate`, `webglContextLostCount`, `videoTrackState`) and a non-punitive 20–30 second reconnection grace window with continuous answer auto-save.
* **Accessibility & Disability Fairness (`egm-comprehension`):** Screen readers trigger blur/shortcuts, speech-to-text triggers lip movement, and dark skin/glasses/ADHD movement degrade landmark/similarity accuracy. Add per-student host accommodation flags (selectively exempting gaze, lip movement, clipboard, or assistive blur) and exam policy presets (e.g., "scratch paper allowed").
* **TOCTOU Enrollment Vulnerability (`egm-design`, `egm-comprehension`):** Google OAuth verifies email ownership, not the person in front of the camera at enrollment. Frame enrollment explicitly as "session-continuity anchoring" unless paired with a host check-in or university photo verification, and purge embeddings automatically after exam completion/appeal TTL.

### Inventive Contradiction Summary (TRIZ)

| Core Contradiction | Applied Software Transform | Secondary Trade-off | Ideal Final Result (IFR) |
| :--- | :--- | :--- | :--- |
| Zero server GPU cost vs. tamper-proof client telemetry | **Inversion + Extraction:** Client AI acts only as an unprivileged filter; server issues unpredictable physical screen-light/micro-gaze challenges and spot-checks keyframes. | Slight UX interruption during liveness checks; round-trip latency sensitivity. | Client tampering cannot forge integrity proof because physical light/camera responses are server-timed. |
| Invisible live escalation vs. WebRTC cold-start spikes & TURN failure | **Preliminary Action + Cushioning:** Pre-warm peer signaling/permissions upfront; degrade automatically to WebP frame bursts over HTTPS/WebSocket on TURN exhaustion. | Idle peer memory overhead; dual viewer rendering paths (video + WebP stream). | Escalation triggers zero mid-exam browser prompts and stays operational even when campus NATs block TURN. |
| Multi-model vision accuracy vs. student laptop CPU/GPU limits | **Dynamics + Extraction:** Duty-cycle at 1 FPS idle, burst to 5 FPS landmarks / ONNX check only on motion, occlusion, or tab re-entry inside a Web Worker. | Worker WebGL fallback complexity on Safari; brief thermal variance. | Exam UI stays responsive with zero dropped frames while vision compute stays near idle on compliant students. |
| OS-level lockdown vs. zero-install browser link access | **Segmentation + Blessing in Disguise:** Mask active exam questions immediately on focus loss and randomize unsubmitted variants; reserve SEB for high-stakes profiles. | Dual exam-delivery rule sets; OS notification blur friction. | Leaving the browser window yields no usable exam advantage even without OS hooks. |

---

## Goals vs. Non-Goals

### In-Scope Goals
* **Two Standalone Pitchable Architectures:** Clear, comparable blueprints for Plan 1 (Autonomous Post-Exam Review) and Plan 2 (Live 3-Tier Invigilation) sharing one canonical event and exam core.
* **`$0` Free-Tier Prototype Execution:** Serverless/free-tier DB with in-memory heartbeat batching, client-side WebGL/WASM inference, and Cloudflare Realtime's 1,000 GB/month free SFU/TURN tier for Plan 2.
* **Auditable, Fair Enforcement:** Explainable per-category violation ledgers, severity-prioritized snapshots, accessible warning modals, accommodation flags, and zero unreviewed automated disqualifications.
* **Concrete Engineering Readiness:** Defined ML models, threading boundaries, state machines, reconnect flows, and observability fields (`attemptId`, `seq`, `ruleVersion`, runtime health metrics).

### Out-of-Scope Non-Goals
* **Preventing Off-Camera Physical Cheating:** Detecting phones, notes, or people outside the webcam's field of view (requiring 360° room scans or secondary phone cameras is excluded from core v1).
* **Custom Native OS Lockdown App:** Building or maintaining custom Electron/C++ kernel-level lockdown clients (delegated exclusively to optional Safe Exam Browser config).
* **Zero-Human Automated Failing/Disqualification:** Neither plan automatically fails or permanently expels a student solely from AI scores without human host confirmation.
* **Mass Multi-Invigilator Sharding (>30 Students/Room):** Dynamic multi-invigilator load balancing and cross-room routing are deferred beyond the 1-invigilator / 30-student prototype target.

---

## Alternatives Weighed

1. **Custom Native Electron / Desktop Lockdown App**
   * *Rejected:* Installing an unsigned desktop binary across Windows, macOS, and Linux creates severe distribution, antivirus false-positive, and maintenance overhead for a prototype, violating the zero-install browser-link requirement. Replaced by browser anti-cheat + optional SEB profile.
2. **Client-Computed Cheating Score**
   * *Rejected:* Calculating the final `0–100` risk score in student-side JavaScript allows trivial DevTools or network-interception spoofing (`score: 0`). Replaced by server-computed scoring over sequenced `ViolationEvent` heartbeats.
3. **Continuous 30-Student Video Streaming & Full-Exam Recording**
   * *Rejected:* Streaming and storing continuous 360p video for 30+ students breaks `$0` bandwidth/storage budgets (~6.75 GB/hour per 30-student room at 500 kbps per stream) and causes invigilator fatigue. Replaced by local edge AI + capped snapshots (Plan 1) or selective 3–4 slot WebRTC escalation (Plan 2).
4. **Automated AI Disqualification Without Human Review**
   * *Rejected:* Uncalibrated 2D webcam heuristics fail regularly on glasses glare, dim rooms, roommates, and assistive tools. Automated termination creates unacceptable false-positive liability. Replaced by advisory post-exam review (Plan 1) and human-confirmed Level 3 locks (Plan 2).
5. **Unthrottled 30 FPS Frame-by-Frame Face Recognition**
   * *Rejected:* Running both `FaceLandmarker` and ArcFace/MobileFaceNet on every frame stalls low-end student laptops, triggers `webglcontextlost`, and drains batteries. Replaced by 1–5 FPS adaptive duty-cycling in a Web Worker + 10–15s / event-triggered identity checks.
6. **Uncapped P2P Mesh WebRTC Without TURN Fallback**
   * *Rejected:* Direct P2P connections fail behind restrictive university symmetric NATs/firewalls, and 10+ direct peer decoders saturate a single invigilator's browser. Replaced by Cloudflare Realtime SFU/TURN with a 3–4 slot cap and HTTPS WebP fallback.
7. **Single Unified Dual-Purpose Scoring Formula**
   * *Rejected:* Using one score for both real-time alerts and post-exam audits either spams the live invigilator with minor cumulative noise or hides sudden severe violations. Replaced by separate `BatchAdvisoryEvaluator` and `StreamingHysteresisEvaluator` consumers over one `ViolationEvent` stream.

---

## Suggestions & Enhancements

*(Separate engineering recommendations and refinements to the original user proposal—optional to adopt or pitch as v1.1 upgrades.)*

1. **Recommended Pitch Strategy — "Build Plan 1 Core First, Graduate to Plan 2":** Present Plan 1 as the immediate working prototype milestone (zero TURN complexity, fast to stabilize, proves ML accuracy on real laptops), built on the shared `ViolationEvent` and `ExamSessionStateMachine` contracts so Plan 2 plugs in cleanly as an optional upgrade if the mentor requires live supervision.
2. **Consider the "1-Model Lite" Shortcut for Rapid Demo (`egm-zoom-out`):** If build time is tight, start Plan 1 with `@mediapipe/tasks-vision` `FaceLandmarker` alone (face count + head pose + blinking) and let the host visually compare the enrollment snapshot against the 8–10 flagged WebP snapshots—adding `onnxruntime-web` ArcFace only after proving need, avoiding 15–35 MB model downloads and dual-GPU context contention during early demos.
3. **Evaluate `@vladmandic/human` vs. Custom MediaPipe + ONNX Glue:** Instead of hand-writing the 5-point affine face alignment warp and CHW tensor normalization between MediaPipe and `onnxruntime-web`, benchmark `@vladmandic/human` (which bundles face detection, mesh, and face descriptor extraction across WebGPU/WebGL/WASM) against custom MediaPipe + ONNX during week 1.
4. **Add "Second-Camera QR Room Anchor" as a Low-Cost Anti-Out-of-Frame Option:** Because a laptop webcam cannot see phones on the desk or notes on the monitor bezel, an optional smartphone-companion mode (student scans a QR code to prop their phone sideways as a low-FPS WebP snapshot side-camera) closes the physical-surroundings gap at near-zero cost without custom apps.
5. **Correcting the "Silent Escalation + Live Mic" Contradiction:** Rename Plan 2 Level 2's silent phase to **Level 2A (Silent Observation Slot)** and any active 1-to-1 audio/modal warning to **Level 2B (Active Intervention)**, so the student-facing UX and system state machine never contradict each other.
6. **Pre-Exam "60-Second Dry Run & Calibration Gate":** Replace cold exam-start failures with a mandatory pre-exam readiness page that caches WASM/ONNX weights (`Cache API`), checks lighting/webcam/audio-autoplay unlock, benchmarks laptop FPS, and captures the baseline face/pose envelope before the exam clock starts.
7. **Server-Triggered Random Luminance Liveness Check:** To defeat looped pre-recorded OBS virtual cameras at zero cost, flash a subtle screen color sequence twice during the exam and verify that the student's face illumination delta on a captured WebP frame matches the server's random sequence.

---

## Key Decisions & Staging for Next Steps

Before moving to formal design (`/egm-draft`) and implementation, the following concrete choices must be locked:

1. **Pitch Selection:** Confirm whether to build **Plan 1 first** (recommended), **Plan 2 directly**, or a **mode-switched shared prototype**.
2. **Target Free-Tier Stack:** Lock exact choices for Frontend, Backend/WebSocket, Database (free-tier Postgres with 60s batched writes + in-memory/Redis ephemeral heartbeats), and Blob Store (free-tier object storage with 14–30 day TTL).
3. **Numeric Thresholds & State Constants:** Define exact `BatchAdvisoryEvaluator` weights (`0–100`), `StreamingHysteresisEvaluator` (`T_enter`, `T_exit`, cooldown seconds), concurrent WebRTC slot cap (`N = 3` or `4`), and reconnection grace window (`20–30s`).
4. **Auth & SEB Policy for Demo vs. Production:** Confirm whether the working prototype uses a fast join-code + roster demo mode alongside university Google OAuth, and whether SEB stays a documented deployment profile using pre-exam browser OAuth + `sebs://` token handoff.
5. **Mandatory Pre-Build Benchmark:** Run a single-page browser benchmark loading MediaPipe `FaceLandmarker` + INT8 MobileFaceNet/ArcFace in a Web Worker on a low-end 8 GB laptop before scaffolding dashboards.
