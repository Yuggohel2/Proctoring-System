# Server-Side ML Output Checker (`bench/ml-demo`)

Standalone local visual demo harness for inspecting the real **YuNet 12-Tensor Face Detector** + **SFace INT8 128-D Recognizer** + **Screen-Luminance Anti-Spoofing** pipeline (`apps/api/src/services/serverFaceVerifier.ts`) without requiring the full exam frontend.

- **100% real local ONNX inference** (`onnxruntime-node` — zero mocks, zero cloud APIs).
- **Zero permanent biometrics stored** — embeddings are computed strictly on-the-fly in memory.
- **Zero changes to frozen contracts or production routes.**

## Quick Start

### 1. Prerequisites (one-time after cloning)
```bash
pnpm install
pnpm setup:models
```

### 2. Run & Auto-Open in Browser

- **Windows (Double-Click):** Double-click `bench/ml-demo/start-demo.cmd`
- **Windows (PowerShell):**
  ```powershell
  .\bench\ml-demo\start-demo.ps1
  ```
- **macOS / Linux / Cross-Platform:**
  ```bash
  pnpm exec tsx bench/ml-demo/server.ts
  ```

The server starts on `http://127.0.0.1:4173` and automatically opens in your default browser.
Pass `--no-open` (or `NO_OPEN=1`) to run headless without launching a browser, or set `DEMO_PORT=4174` to use another port.

## What You Can Demonstrate

1. **Same Person (`VERIFIED` / `GREEN`):** Two photos of the same candidate pass with SFace cosine `>= 0.36`.
2. **Proxy / Imposter (`MISMATCH_HARD` / `RED`):** A different candidate fails with SFace cosine `< 0.25`.
3. **Two People on Camera (`INVALID_FACE_COUNT` / `RED`):** YuNet draws red bounding boxes around both faces and rejects the frame.
4. **Static Photo Spoof (`SCREEN_LUMINANCE` -> `AMBER`):** Demonstrates `verifySpotCheck()` catching `liveness_luminance_low_delta` when face luminance does not respond to screen tint.
5. **Live Laptop Webcam & File Upload:** Enroll your own face (or upload any ID photo), verify live frames, and trigger the real 380 ms Screen-Luminance anti-spoof flash test.
