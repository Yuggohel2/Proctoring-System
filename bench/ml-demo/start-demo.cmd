@echo off
setlocal
cd /d "%~dp0..\.."

echo Starting Proctoring ML Output Checker (YuNet + SFace ONNX)...
if exist "node_modules\.bin\tsx.cmd" (
  call "node_modules\.bin\tsx.cmd" "bench\ml-demo\server.ts" %*
) else (
  call npx tsx "bench\ml-demo\server.ts" %*
)

if errorlevel 1 (
  echo.
  echo [ml-demo] Server exited with an error. Make sure "pnpm install" and "pnpm setup:models" have been run.
  pause
)
