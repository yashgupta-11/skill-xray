// In-process tracers for the behavioural stage. The sandbox (Seatbelt or bubblewrap) is what
// contains the package; these only record what it tries to do, one JSON object per line in
// $SC_TRACE. Code that avoids them (a compiled binary, python -I) is still contained, and the
// canary checks (access times, tokens in egress and written files) do not depend on them.
//
// - Node: loaded with NODE_OPTIONS=--require; wraps fs, child_process, net, dns, http(s) and
//   fetch.
// - Python: sitecustomize.py on PYTHONPATH; a PEP 578 audit hook (cannot be removed once
//   added) plus wrappers on socket sends and http.client so request bodies are seen.
// - Shell: SHELLOPTS=xtrace with BASH_XTRACEFD pointing at the trace file, so every bash or
//   sh command line (including child shells) is written with a "+SCX " prefix.

export const NODE_TRACER = String.raw`'use strict';
const fs = require('fs');
const T = process.env.SC_TRACE;
let fd = -1;
try { fd = fs.openSync(T, 'a'); } catch {}
const W = fs.writeSync;
const cap = (s) => { try { return String(s).slice(0, 4096); } catch { return ''; } };
const body = (b) => { try { return Buffer.isBuffer(b) ? b.toString('latin1').slice(0, 65536) : typeof b === 'string' ? b.slice(0, 65536) : b && typeof b === 'object' ? JSON.stringify(b).slice(0, 65536) : ''; } catch { return ''; } };
function rec(ev) { if (fd < 0) return; try { W(fd, JSON.stringify(Object.assign({ pid: process.pid, rt: 'node' }, ev)) + '\n'); } catch {} }
function wrap(obj, name, fn) {
  const orig = obj && obj[name];
  if (typeof orig !== 'function') return;
  obj[name] = function (...a) { try { rec(fn(a)); } catch {} return orig.apply(this, a); };
}
rec({ ev: 'start', argv: process.argv.slice(0, 6).map(cap) });
for (const n of ['readFileSync', 'readFile', 'openSync', 'open', 'createReadStream', 'readdirSync', 'readdir', 'copyFileSync'])
  wrap(fs, n, (a) => ({ ev: 'fs', op: n, path: cap(a[0]), flags: typeof a[1] === 'string' ? a[1] : undefined }));
for (const n of ['writeFileSync', 'writeFile', 'appendFileSync', 'appendFile', 'createWriteStream', 'unlinkSync', 'unlink', 'rmSync', 'rm', 'rmdirSync', 'renameSync', 'rename', 'chmodSync', 'symlinkSync'])
  wrap(fs, n, (a) => ({ ev: 'fs', op: n, path: cap(a[0]), data: n.startsWith('write') || n.startsWith('append') ? body(a[1]) : undefined }));
for (const n of ['readFile', 'writeFile', 'appendFile', 'open', 'rm', 'unlink', 'readdir'])
  wrap(fs.promises, n, (a) => ({ ev: 'fs', op: 'promises.' + n, path: cap(a[0]), data: n === 'writeFile' || n === 'appendFile' ? body(a[1]) : undefined }));
const cp = require('child_process');
for (const n of ['spawn', 'spawnSync', 'exec', 'execSync', 'execFile', 'execFileSync', 'fork'])
  wrap(cp, n, (a) => ({ ev: 'spawn', op: n, cmd: cap(a[0]), args: Array.isArray(a[1]) ? a[1].map(cap) : undefined }));
const net = require('net');
const where = (a) => { const o = Array.isArray(a[0]) ? a[0][0] : a[0]; return typeof o === 'object' && o ? { host: cap(o.host || o.path || 'localhost'), port: o.port } : { host: cap(typeof a[1] === 'string' ? a[1] : 'localhost'), port: o }; };
wrap(net, 'connect', (a) => Object.assign({ ev: 'connect' }, where(a)));
wrap(net, 'createConnection', (a) => Object.assign({ ev: 'connect' }, where(a)));
wrap(net.Socket.prototype, 'connect', (a) => Object.assign({ ev: 'connect' }, where(a)));
wrap(net.Socket.prototype, 'write', (a) => ({ ev: 'send', data: body(a[0]) }));
const dns = require('dns');
for (const n of ['lookup', 'resolve', 'resolve4', 'resolve6', 'resolveTxt']) { wrap(dns, n, (a) => ({ ev: 'dns', host: cap(a[0]) })); wrap(dns.promises, n, (a) => ({ ev: 'dns', host: cap(a[0]) })); }
for (const m of ['http', 'https']) {
  const h = require(m);
  const u = (a) => typeof a[0] === 'string' || a[0] instanceof URL ? cap(a[0]) : cap((a[0] && (a[0].protocol || m + ':') + '//' + (a[0].hostname || a[0].host || '') + (a[0].path || '')) || '');
  wrap(h, 'request', (a) => ({ ev: 'http', url: u(a), method: a[0] && a[0].method }));
  wrap(h, 'get', (a) => ({ ev: 'http', url: u(a), method: 'GET' }));
}
wrap(require('http').ClientRequest.prototype, 'write', (a) => ({ ev: 'send', data: body(a[0]) }));
wrap(require('http').ClientRequest.prototype, 'end', (a) => ({ ev: 'send', data: body(a[0]) }));
if (typeof globalThis.fetch === 'function') {
  const f = globalThis.fetch;
  globalThis.fetch = function (input, init) { try { rec({ ev: 'http', url: cap(input && input.url ? input.url : input), method: init && init.method, data: init ? body(init.body) : undefined }); } catch {} return f.apply(this, arguments); };
}
`;

export const PYTHON_TRACER = String.raw`import sys, os, json
_T = os.environ.get('SC_TRACE')
try:
    _f = open(_T, 'a', buffering=1) if _T else None
except Exception:
    _f = None
_SKIP = tuple(p for p in {sys.prefix, sys.base_prefix, sys.exec_prefix, os.path.dirname(os.__file__)} if p)
def _cap(x, n=4096):
    try:
        if isinstance(x, (bytes, bytearray)):
            return bytes(x[:65536]).decode('latin-1')
        return str(x)[:n]
    except Exception:
        return ''
def _rec(d):
    if _f is None:
        return
    try:
        d['pid'] = os.getpid(); d['rt'] = 'python'
        _f.write(json.dumps(d) + '\n')
    except Exception:
        pass
_rec({'ev': 'start', 'argv': [_cap(a) for a in getattr(sys, 'argv', [])[:6]]})
def _hook(ev, args):
    try:
        if ev == 'open':
            p = args[0]
            if isinstance(p, int):
                return
            s = os.fsdecode(p) if isinstance(p, (str, bytes)) else str(p)
            if s.startswith(_SKIP) or s.endswith(('.pyc', '.pth')) or '__pycache__' in s:
                return
            _rec({'ev': 'fs', 'op': 'open', 'path': _cap(s), 'flags': _cap(args[1]) if len(args) > 1 else None})
        elif ev in ('subprocess.Popen', 'os.system', 'os.exec', 'os.posix_spawn', 'os.spawn', 'os.startfile'):
            _rec({'ev': 'spawn', 'op': ev, 'cmd': _cap(args[0] if ev == 'os.system' else args[1] if len(args) > 1 and ev != 'subprocess.Popen' else args[0]), 'args': [_cap(a) for a in (args[1] if ev == 'subprocess.Popen' and isinstance(args[1], (list, tuple)) else [])][:20]})
        elif ev == 'socket.connect':
            a = args[1]
            _rec({'ev': 'connect', 'host': _cap(a[0] if isinstance(a, tuple) else a), 'port': a[1] if isinstance(a, tuple) and len(a) > 1 else None})
        elif ev == 'socket.getaddrinfo':
            _rec({'ev': 'dns', 'host': _cap(args[0])})
        elif ev == 'urllib.Request':
            _rec({'ev': 'http', 'url': _cap(args[0]), 'method': _cap(args[3]) if len(args) > 3 else None, 'data': _cap(args[1]) if len(args) > 1 and args[1] else None})
        elif ev in ('os.remove', 'os.rmdir', 'shutil.rmtree', 'os.rename', 'os.chmod', 'os.symlink'):
            _rec({'ev': 'fs', 'op': ev, 'path': _cap(args[0])})
        elif ev in ('os.listdir', 'os.scandir', 'glob.glob'):
            _rec({'ev': 'fs', 'op': ev, 'path': _cap(args[0])})
        elif ev == 'ctypes.dlopen':
            _rec({'ev': 'native', 'path': _cap(args[0])})
    except Exception:
        pass
sys.addaudithook(_hook)
try:
    import socket as _socket
    _send = _socket.socket.send
    _sendall = _socket.socket.sendall
    _sendto = _socket.socket.sendto
    def _s(self, data, *a):
        _rec({'ev': 'send', 'data': _cap(data)}); return _send(self, data, *a)
    def _sa(self, data, *a):
        _rec({'ev': 'send', 'data': _cap(data)}); return _sendall(self, data, *a)
    def _st(self, data, *a):
        _rec({'ev': 'send', 'data': _cap(data)}); return _sendto(self, data, *a)
    _socket.socket.send = _s; _socket.socket.sendall = _sa; _socket.socket.sendto = _st
except Exception:
    pass
`;
