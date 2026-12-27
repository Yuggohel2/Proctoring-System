import { execFile, execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import { describe, expect, it } from 'vitest';

/**
 * M0 Spike C (Issue #5) — Un-mocked Docker-on-Windows & Linux CI verification.
 * NEVER mock child_process or docker here.
 */

const IMAGE_TAG = 'proctor-py-grader:1.0';
const DOCKER_BIN = process.env.DOCKER_BIN || 'docker';
const REQUIRE_DOCKER = process.env.CI === 'true' || process.env.REQUIRE_DOCKER_TESTS === '1';

interface GraderInput {
  id: string;
  stdin: string;
  timeLimitMs: number;
}

interface GraderResultItem {
  id: string;
  stdout: string;
  stderr: string;
  exitCode: number;
  timedOut: boolean;
  runtimeMs: number;
}

interface GraderResponse {
  results: GraderResultItem[];
}

function checkDockerReady(): { available: boolean; reason?: string } {
  try {
    execFileSync(DOCKER_BIN, ['image', 'inspect', IMAGE_TAG], {
      stdio: 'pipe',
      timeout: 10_000,
    });
    return { available: true };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { available: false, reason: msg };
  }
}

function runContainer(payload: {
  sourceCode: string;
  inputs: GraderInput[];
}): Promise<{ response: GraderResponse; stderr: string; wallMs: number; cpuLimitSec: number }> {
  const totalMs = payload.inputs.reduce((sum, tc) => sum + Math.max(50, tc.timeLimitMs), 0);
  const cpuLimitSec = Math.ceil(totalMs / 1000) + 5;
  const hostTimeoutMs = (cpuLimitSec + 10) * 1000;
  const containerName = `proctor-spike-${crypto.randomUUID().slice(0, 12)}`;

  const args = [
    'run',
    '--rm',
    '-i',
    '--name',
    containerName,
    '--network',
    'none',
    '--read-only',
    '--tmpfs',
    '/tmp:rw,noexec,nosuid,size=16m',
    '--memory',
    '128m',
    '--memory-swap',
    '128m',
    '--cpus',
    '0.5',
    '--pids-limit',
    '32',
    '--cap-drop=ALL',
    '--security-opt',
    'no-new-privileges:true',
    '--user',
    '65534:65534',
    '--ulimit',
    `cpu=${cpuLimitSec}:${cpuLimitSec}`,
    '--ulimit',
    'fsize=1048576:1048576',
    IMAGE_TAG,
    'python3',
    '-I',
    '/runner/harness.py',
  ];

  const start = Date.now();
  return new Promise((resolve, reject) => {
    const child = execFile(
      DOCKER_BIN,
      args,
      {
        timeout: hostTimeoutMs,
        killSignal: 'SIGKILL',
        maxBuffer: 4 * 1024 * 1024,
      },
      (error, stdout, stderr) => {
        const wallMs = Date.now() - start;
        if (error) {
          // Ensure container cannot linger after a host-side timeout.
          try {
            execFileSync(DOCKER_BIN, ['kill', containerName], { stdio: 'ignore', timeout: 5_000 });
          } catch {
            // Container may already have exited.
          }
          reject(
            new Error(
              `docker run failed (wallMs=${wallMs}, code=${String((error as NodeJS.ErrnoException).code)}): ${error.message}\nstderr=${stderr}\nstdout=${stdout}`,
            ),
          );
          return;
        }
        try {
          const parsed = JSON.parse(stdout) as GraderResponse;
          resolve({ response: parsed, stderr, wallMs, cpuLimitSec });
        } catch (parseErr) {
          reject(
            new Error(
              `Invalid harness JSON: ${String(parseErr)}\nstdout=${stdout}\nstderr=${stderr}`,
            ),
          );
        }
      },
    );

    if (!child.stdin) {
      reject(new Error('Failed to open stdin pipe to docker run'));
      return;
    }
    child.stdin.on('error', () => {
      // Handled via execFile completion callback.
    });
    child.stdin.end(JSON.stringify(payload));
  });
}

const dockerStatus = checkDockerReady();

if (!dockerStatus.available && REQUIRE_DOCKER) {
  describe('Integration: Spike C — Hardened Docker Grader (REQUIRED)', () => {
    it(`requires ${IMAGE_TAG} to be built and Docker daemon running`, () => {
      throw new Error(
        `Docker image ${IMAGE_TAG} unavailable with REQUIRE_DOCKER_TESTS/CI enabled: ${dockerStatus.reason}`,
      );
    });
  });
} else {
  describe.skipIf(!dockerStatus.available)(
    'Integration: Spike C — Hardened Docker Grader (Un-Mocked)',
    () => {
      it('executes multiple inputs cleanly with zero bind mounts and reports latency', async () => {
        const { response, wallMs, stderr, cpuLimitSec } = await runContainer({
          sourceCode: 'a, b = map(int, input().split())\nprint(a + b)\n',
          inputs: [
            { id: 't1', stdin: '2 3\n', timeLimitMs: 2000 },
            { id: 't2', stdin: '-10 25\n', timeLimitMs: 2000 },
          ],
        });

        console.log(
          `[spike-c] wallMs=${wallMs} cpuLimitSec=${cpuLimitSec} results=${response.results
            .map((r) => `${r.id}:${r.runtimeMs}ms`)
            .join(',')} stderrLen=${stderr.length}`,
        );
        if (stderr.trim()) {
          console.log(`[spike-c] docker stderr: ${stderr.trim()}`);
        }

        expect(response.results).toHaveLength(2);
        expect(response.results[0]).toMatchObject({
          id: 't1',
          stdout: '5\n',
          exitCode: 0,
          timedOut: false,
        });
        expect(response.results[1]).toMatchObject({
          id: 't2',
          stdout: '15\n',
          exitCode: 0,
          timedOut: false,
        });
      });

      it('enforces uid 65534, read-only rootfs, 0444 solution.py, --network none, noexec /tmp, and zero expectedStdout', async () => {
        const probeCode = [
          'import json, os, socket, subprocess, sys',
          'checks = {}',
          'checks["uid"] = os.getuid()',
          'for label, fn in [',
          '    ("write_runner", lambda: open("/runner/hack.txt", "w").write("x")),',
          '    ("write_solution", lambda: open("/tmp/solution.py", "w").write("x")),',
          '    ("network_connect", lambda: socket.create_connection(("1.1.1.1", 53), timeout=1)),',
          ']:',
          '    try:',
          '        fn()',
          '        checks[label] = "ALLOWED"',
          '    except Exception as e:',
          '        checks[label] = "BLOCKED:" + type(e).__name__',
          'try:',
          '    p = os.path.join(os.getcwd(), "runme")',
          '    open(p, "w").write("#!/bin/sh\\necho hi\\n")',
          '    os.chmod(p, 0o755)',
          '    subprocess.check_call([p])',
          '    checks["exec_tmp"] = "ALLOWED"',
          'except Exception as e:',
          '    checks["exec_tmp"] = "BLOCKED:" + type(e).__name__',
          'checks["env_has_expected"] = any("expected" in k.lower() or "expected" in v.lower() for k, v in os.environ.items())',
          'checks["tmp_entries"] = sorted(os.listdir("/tmp"))',
          'print(json.dumps(checks))',
        ].join('\n');

        const { response } = await runContainer({
          sourceCode: probeCode,
          inputs: [{ id: 'sec-1', stdin: '', timeLimitMs: 3000 }],
        });

        expect(response.results[0].exitCode).toBe(0);
        expect(response.results[0].timedOut).toBe(false);
        const checks = JSON.parse(response.results[0].stdout) as {
          uid: number;
          write_runner: string;
          write_solution: string;
          network_connect: string;
          exec_tmp: string;
          env_has_expected: boolean;
          tmp_entries: string[];
        };
        expect(checks.uid).toBe(65534);
        expect(checks.write_runner).toMatch(/^BLOCKED:/);
        expect(checks.write_solution).toMatch(/^BLOCKED:/);
        expect(checks.network_connect).toMatch(/^BLOCKED:/);
        expect(checks.exec_tmp).toMatch(/^BLOCKED:/);
        expect(checks.env_has_expected).toBe(false);
        expect(checks.tmp_entries).toEqual(['run_0', 'solution.py']);
      });

      it('kills infinite loops + orphan children on timeout and wipes chmod-sabotaged /tmp/run_0 before next test', async () => {
        const code = [
          'import os, subprocess, sys',
          'mode = input().strip()',
          'if mode == "sabotage":',
          '    os.makedirs("locked_dir", exist_ok=True)',
          '    with open("locked_dir/junk.txt", "w") as f:',
          '        f.write("x" * 1024)',
          '    os.chmod("locked_dir/junk.txt", 0o400)',
          '    os.chmod("locked_dir", 0o500)',
          '    subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])',
          '    while True:',
          '        pass',
          'else:',
          '    print(f"cwd={os.listdir(\'.\')}|tmp={sorted(os.listdir(\'/tmp\'))}|after_tle_ok")',
        ].join('\n');

        const { response } = await runContainer({
          sourceCode: code,
          inputs: [
            { id: '../escape-attempt', stdin: 'sabotage\n', timeLimitMs: 600 },
            { id: 't2', stdin: 'clean\n', timeLimitMs: 2000 },
          ],
        });

        expect(response.results).toHaveLength(2);
        expect(response.results[0].id).toBe('../escape-attempt');
        expect(response.results[0].timedOut).toBe(true);
        expect(response.results[1].exitCode).toBe(0);
        expect(response.results[1].timedOut).toBe(false);
        expect(response.results[1].stdout.trim()).toBe(
          "cwd=[]|tmp=['run_1', 'solution.py']|after_tle_ok",
        );
      });

      it('reaps detached orphan child processes even when the main student process exits 0', async () => {
        const code = [
          'import os, subprocess, sys, time',
          'mode = input().strip()',
          'if mode == "spawn":',
          '    subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])',
          '    print("spawned")',
          'else:',
          '    time.sleep(0.1)',
          '    survivors = []',
          '    my_pid = os.getpid()',
          '    for name in os.listdir("/proc"):',
          '        if not name.isdigit():',
          '            continue',
          '        pid = int(name)',
          '        if pid == my_pid:',
          '            continue',
          '        try:',
          '            cmd = open(f"/proc/{pid}/cmdline", "rb").read().decode("utf-8", "ignore")',
          '            if "time.sleep(30)" in cmd:',
          '                survivors.append(pid)',
          '        except OSError:',
          '            pass',
          '    print(f"survivors={len(survivors)}")',
        ].join('\n');

        const { response } = await runContainer({
          sourceCode: code,
          inputs: [
            { id: 'spawn', stdin: 'spawn\n', timeLimitMs: 2000 },
            { id: 'check', stdin: 'check\n', timeLimitMs: 2000 },
          ],
        });

        expect(response.results[0]).toMatchObject({
          id: 'spawn',
          stdout: 'spawned\n',
          exitCode: 0,
          timedOut: false,
        });
        expect(response.results[1]).toMatchObject({
          id: 'check',
          stdout: 'survivors=0\n',
          exitCode: 0,
          timedOut: false,
        });
      });

      it('caps flooded stdout at 65_536 bytes without OOM and survives --pids-limit 32', async () => {
        const code = [
          'import subprocess, sys',
          'mode = input().strip()',
          'if mode == "flood":',
          '    sys.stdout.write("A" * 200000)',
          'elif mode == "fork":',
          '    procs = []',
          '    blocked = 0',
          '    for _ in range(40):',
          '        try:',
          '            procs.append(subprocess.Popen(["sleep", "5"]))',
          '        except OSError:',
          '            blocked += 1',
          '    for p in procs:',
          '        p.kill()',
          '    print(f"blocked={blocked}")',
          'else:',
          '    print("recovered")',
        ].join('\n');

        const { response } = await runContainer({
          sourceCode: code,
          inputs: [
            { id: 'flood', stdin: 'flood\n', timeLimitMs: 3000 },
            { id: 'fork', stdin: 'fork\n', timeLimitMs: 3000 },
            { id: 'ok', stdin: 'ok\n', timeLimitMs: 2000 },
          ],
        });

        expect(response.results).toHaveLength(3);
        expect(response.results[0].exitCode).toBe(0);
        expect(response.results[0].timedOut).toBe(false);
        expect(Buffer.byteLength(response.results[0].stdout, 'utf8')).toBeLessThanOrEqual(65_536);

        expect(response.results[1].exitCode).toBe(0);
        expect(response.results[1].timedOut).toBe(false);
        const match = response.results[1].stdout.trim().match(/^blocked=(\d+)$/);
        expect(match).not.toBeNull();
        expect(Number(match![1])).toBeGreaterThan(0);

        expect(response.results[2]).toMatchObject({
          id: 'ok',
          stdout: 'recovered\n',
          exitCode: 0,
          timedOut: false,
        });
      });
    },
  );
}
