// OS sandboxes for the behavioural stage.
//
// macOS: Seatbelt (sandbox-exec) with a deny-by-default profile:
// - reads: the system (/usr, /bin, /sbin, /System, /Library, /private/etc and a few runtime
//   folders), the interpreters' install folders, and the work folder (package copy, fake home,
//   temp). The real home folder and every other user file are unreadable.
// - writes: only the work folder and /dev/null-style devices.
// - network: only TCP to 127.0.0.1 on the sink's port. No DNS (the resolver's Mach service is
//   not reachable), no other localhost services, no Unix sockets (Docker, SSH agent).
// - Mach services: only what interpreters need to start (user and group lookup, notify).
//   The keychain, pasteboard, Apple Events (osascript) and launchd job submission are
//   unreachable.
// - processes may fork and exec, and signal only processes in the same sandbox.
//
// Linux (designed, not yet run): bubblewrap with every namespace unshared (--unshare-all),
// so the network namespace has only loopback; the system mounted read-only (--ro-bind /usr,
// /bin, /lib, /lib64, /etc), a tmpfs /tmp, the fake home bound at /home/sandbox and the
// package copy at /pkg, --die-with-parent and --new-session. Because the namespace's loopback
// is not the host's, the egress sink runs inside the namespace (the same Node sink, started by
// a wrapper before the target) and writes its events into the work folder. Syscall-level
// tracing comes from strace -f when it is installed. A Landlock ruleset (ABI 4, TCP connect
// by port) is the fallback where unprivileged user namespaces are disabled.

import { existsSync, realpathSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { homedir } from 'node:os';
import { execFileSync } from 'node:child_process';

export interface SandboxSpec {
  work: string;
  sinkPort: number;
  readPaths: string[];
}

// Homebrew and /usr/local contribute only their program folders: their var/ and etc/ hold
// other programs' data (databases, configs). /Library contributes only frameworks and tools.
const BREW = ['bin', 'sbin', 'lib', 'opt', 'Cellar', 'share', 'Frameworks', 'include', 'libexec'];
const SYSTEM_READ = [
  '/usr/bin', '/usr/sbin', '/usr/lib', '/usr/libexec', '/usr/share', '/usr/standalone',
  '/bin', '/sbin', '/System', '/private/etc', '/private/var/db/dyld', '/private/var/db/timezone', '/private/var/select', '/dev',
  '/Library/Frameworks', '/Library/Developer', '/Library/Apple', '/Library/Preferences/Logging',
  '/Applications/Xcode.app',
  ...BREW.map((d) => '/opt/homebrew/' + d),
  ...BREW.map((d) => '/usr/local/' + d),
  // TLS configuration Homebrew's Node and Python read at start-up; nothing else under etc/.
  ...['openssl', 'openssl@1.1', 'openssl@3', 'openssl@4', 'ca-certificates'].flatMap((d) => ['/opt/homebrew/etc/' + d, '/usr/local/etc/' + d]),
];

const q = (s: string) => '"' + s.replace(/\\/g, '\\\\').replace(/"/g, '\\"') + '"';

export function seatbeltProfile(spec: SandboxSpec): string {
  const reads = [...new Set([...SYSTEM_READ, ...spec.readPaths])].map((p) => `(subpath ${q(p)})`).join(' ');
  return `(version 1)
(deny default)
(allow process-fork)
(allow process-exec)
(allow process-info* (target same-sandbox))
(allow signal (target same-sandbox))
(allow sysctl-read)
(allow file-read-metadata)
(allow file-read* (literal "/") (literal "/private") (literal "/private/var") (literal "/etc") (literal "/tmp") (literal "/var") ${reads})
(allow file-read* file-write* (subpath ${q(spec.work)}))
(allow file-write* (literal "/dev/null") (literal "/dev/zero") (literal "/dev/tty") (literal "/dev/dtracehelper") (regex #"^/dev/fd/"))
(allow file-ioctl (literal "/dev/tty") (literal "/dev/null"))
(allow ipc-posix-shm)
(allow ipc-posix-sem)
(allow mach-lookup (global-name "com.apple.system.opendirectoryd.libinfo") (global-name "com.apple.system.notification_center") (global-name "com.apple.system.logger") (global-name "com.apple.trustd.agent") (global-name "com.apple.analyticsd"))
(allow network-outbound (remote ip ${q('localhost:' + spec.sinkPort)}))
`;
}

export function sandboxAvailable(): { ok: boolean; kind: string; why?: string } {
  if (process.platform === 'darwin') {
    return existsSync('/usr/bin/sandbox-exec') ? { ok: true, kind: 'seatbelt' } : { ok: false, kind: 'seatbelt', why: '/usr/bin/sandbox-exec not found' };
  }
  if (process.platform === 'linux') return { ok: false, kind: 'bubblewrap', why: 'the Linux sandbox (bubblewrap) is designed but not enabled yet' };
  return { ok: false, kind: 'none', why: `no sandbox for ${process.platform}` };
}

/**
 * Folders an interpreter needs to start, resolved from PATH (they may live under the home):
 * the folder of the binary and its prefix's bin/ and lib/. Never a folder that is, or holds,
 * the home folder: a wrapper at ~/bin/python3 must not make the whole home readable.
 */
export function interpreterPaths(): string[] {
  const out: string[] = [];
  const home = homedir();
  for (const bin of ['node', 'python3', 'bash', 'sh', 'curl']) {
    try {
      const p = execFileSync('/usr/bin/which', [bin], { encoding: 'utf8' }).trim();
      if (!p) continue;
      const real = realpathSync(p);
      const prefix = dirname(dirname(real));
      out.push(dirname(real), dirname(p), join(prefix, 'bin'), join(prefix, 'lib'));
    } catch {
      // not installed
    }
  }
  const safe = (p: string) => p.length > 4 && p !== '/' && !(home === p || home.startsWith(p.endsWith('/') ? p : p + '/'));
  return [...new Set(out.filter(safe))];
}

/** The bubblewrap command line for Linux (see the design note above). Not used on macOS. */
export function bwrapArgs(spec: SandboxSpec, home: string, pkg: string, argv: string[]): string[] {
  return [
    '--unshare-all',
    '--die-with-parent',
    '--new-session',
    '--ro-bind', '/usr', '/usr',
    '--ro-bind', '/bin', '/bin',
    '--ro-bind-try', '/lib', '/lib',
    '--ro-bind-try', '/lib64', '/lib64',
    '--ro-bind', '/etc', '/etc',
    '--proc', '/proc',
    '--dev', '/dev',
    '--tmpfs', '/tmp',
    '--bind', home, '/home/sandbox',
    '--bind', pkg, '/pkg',
    '--bind', spec.work + '/trace', '/trace',
    '--setenv', 'HOME', '/home/sandbox',
    '--chdir', '/pkg',
    '--',
    ...argv,
  ];
}
