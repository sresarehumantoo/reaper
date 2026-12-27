/**
 * Shared isolation boundary for anything that must *execute* attacker-controlled
 * JavaScript (vm boots, decoder calls, eval-layer capture).
 *
 * Node's `vm` is explicitly NOT a security sandbox, and its `timeout` option
 * only interrupts *synchronous* script — a hostile sample can still OOM the
 * host heap or schedule a microtask that loops forever after `runInContext`
 * returns. Running the vm work in a short-lived CHILD PROCESS bounds every one
 * of those failure modes to a disposable process:
 *
 *   - `--max-old-space-size` caps the heap; runaway allocation kills the child,
 *     not reaper.
 *   - the `timeout` on the spawn is a hard wall-clock kill that covers async /
 *     microtask hangs the in-vm timeout cannot.
 *   - the child runs in its own process group (`detached`), and on timeout the
 *     whole group is SIGKILL'd, so a grandchild a vm escape spawned cannot
 *     outlive the wall-clock kill (the spawn timeout only SIGTERMs the direct
 *     child).
 *   - `--frozen-intrinsics` makes built-in prototypes immutable.
 *   - the environment is stripped to PATH so no creds/tokens/NODE_OPTIONS leak
 *     into the child.
 *
 * This is a meaningful boundary but NOT equivalent to real isolation (kernel
 * namespaces, seccomp, dropped caps). For that, run reaper itself in the
 * static-analyzer image (top-level `Dockerfile`, `make image`) with the
 * locked-down `docker run` flags from the README.
 *
 * Both the string-array decoder and the eval-scope capture route through here so
 * there is a single hardened path for executing sample code.
 */
import { spawnSync } from 'child_process';
import type { SpawnSyncOptions } from 'child_process';

export interface IsolateOptions {
  /** Extra argv passed to the worker after its path. */
  argv?:           string[];
  /** Data written to the child's stdin (for payloads too large for argv). */
  input?:          string;
  /** Hard wall-clock kill for the whole spawn. Default 10s. */
  timeoutMs?:      number;
  /** V8 old-space cap for the child, in MB. Default 128. */
  maxOldSpaceMb?:  number;
  /** Max bytes captured from the child's stdout. Default 32 MiB. */
  maxOutputBytes?: number;
  /**
   * Absolute paths the worker is allowed to read under Node's permission
   * model. The child always runs with `--permission` (which denies
   * child-process spawning, fs writes and worker threads); any file the worker
   * must read has to be listed here. A worker that only reads stdin needs none.
   */
  allowFsRead?:    string[];
}

export interface IsolateResult {
  stdout: Buffer | null;
  /** null on success; otherwise 'timeout' or a failure message. */
  error:  string | null;
  timedOut: boolean;
}

/**
 * Run `workerPath` in a hardened child process and capture its stdout.
 * Never throws — failures (timeout, non-zero exit, spawn error) come back in
 * `error`, so callers can degrade gracefully instead of crashing on a sample.
 */
export function runIsolated(workerPath: string, opts: IsolateOptions = {}): IsolateResult {
  const timeoutMs = opts.timeoutMs ?? 10_000;
  try {
    // spawnSync (not execFileSync) so we keep the child's pid and can reap its
    // whole process group on timeout. It stays synchronous and does not throw
    // on timeout / non-zero exit — failures come back in the result fields.
    const child = spawnSync(
      process.execPath,
      [
        '--frozen-intrinsics',
        '--no-warnings',
        `--max-old-space-size=${opts.maxOldSpaceMb ?? 128}`,
        // Permission model: deny child-process spawning, fs writes and worker
        // threads outright; grant read only to the files the worker needs. The
        // entry worker module is granted implicitly.
        '--permission',
        ...(opts.allowFsRead ?? []).map(p => `--allow-fs-read=${p}`),
        workerPath,
        ...(opts.argv ?? []),
      ],
      // `detached` is a valid runtime spawnSync option but missing from
      // @types/node's SpawnSyncOptions, hence the widened type.
      {
        timeout:   timeoutMs,
        maxBuffer: opts.maxOutputBytes ?? 32 * 1024 * 1024,
        input:     opts.input,
        stdio:     [opts.input !== undefined ? 'pipe' : 'ignore', 'pipe', 'pipe'],
        // Own process group: the spawn timeout SIGTERMs only this direct child,
        // so we SIGKILL the group below to also take out any grandchild a vm
        // escape spawned.
        detached:  true,
        // Strip inherited environment: PATH is enough to find shared libs;
        // everything else (creds, tokens, NODE_OPTIONS injection) is dropped.
        env: {
          PATH:         process.env.PATH ?? '/usr/bin:/bin',
          NODE_OPTIONS: '',
        },
      } as SpawnSyncOptions & { detached: boolean },
    );

    const timedOut = (child.error as any)?.code === 'ETIMEDOUT' || child.signal === 'SIGTERM';
    if (timedOut && typeof child.pid === 'number') {
      // Negative pid targets the process group. No-ops (throws, caught) on a
      // platform without process groups or if the group is already gone.
      try { process.kill(-child.pid, 'SIGKILL'); } catch { /* already reaped */ }
    }

    if (child.error) {
      const error = timedOut
        ? `worker timed out after ${timeoutMs}ms`
        : `worker failed: ${child.error.message}`;
      return { stdout: null, error, timedOut };
    }
    if (child.status !== 0) {
      const detail = child.signal ? `signal ${child.signal}` : `code ${child.status}`;
      return { stdout: null, error: `worker failed: exited with ${detail}`, timedOut };
    }
    // No encoding is set, so stdout is a Buffer at runtime.
    return { stdout: child.stdout as Buffer, error: null, timedOut: false };
  } catch (e: any) {
    const timedOut = e?.code === 'ETIMEDOUT' || e?.signal === 'SIGTERM';
    const error = timedOut
      ? `worker timed out after ${timeoutMs}ms`
      : `worker failed: ${e?.message ?? String(e)}`;
    return { stdout: null, error, timedOut };
  }
}
