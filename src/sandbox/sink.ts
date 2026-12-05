// Loopback egress sink for the behavioural stage.
//
// The sandbox has no real network: the only address it may connect to is this server on
// 127.0.0.1, and HTTP_PROXY / HTTPS_PROXY / ALL_PROXY point there, so ordinary HTTP clients
// (curl, Python urllib and requests, Node fetch with NODE_USE_ENV_PROXY) send their requests
// here instead of to the internet. Plain HTTP requests are recorded whole (method, URL,
// headers, first 64 KB of body); HTTPS through CONNECT records the destination host and the
// TLS ClientHello's server name, then closes. Nothing is ever forwarded.

import { createServer, type Server } from 'node:net';

export interface EgressEvent {
  kind: 'http' | 'connect' | 'raw';
  host: string;
  port?: number;
  method?: string;
  url?: string;
  headers?: string;
  body?: string;
}

const MAX = 64 * 1024;

export interface Sink {
  port: number;
  events: EgressEvent[];
  close(): Promise<void>;
}

/** Server name from a TLS ClientHello, if the bytes are one. */
function sniOf(b: Buffer): string | undefined {
  try {
    if (b[0] !== 0x16) return undefined;
    let p = 5 + 4 + 2 + 32;
    p += 1 + b[p];
    p += 2 + b.readUInt16BE(p);
    p += 1 + b[p];
    const extEnd = p + 2 + b.readUInt16BE(p);
    p += 2;
    while (p + 4 <= extEnd) {
      const type = b.readUInt16BE(p);
      const len = b.readUInt16BE(p + 2);
      if (type === 0) return b.subarray(p + 9, p + 9 + b.readUInt16BE(p + 7)).toString('latin1');
      p += 4 + len;
    }
  } catch {
    return undefined;
  }
  return undefined;
}

export function startSink(): Promise<Sink> {
  const events: EgressEvent[] = [];
  // The package decides how many connections it opens; the parent keeps a bounded record
  // (each event is already capped in size), so a flood cannot exhaust the scanner's memory.
  const record = (e: EgressEvent) => {
    if (events.length < 5000) events.push(e);
  };
  const server: Server = createServer((sock) => {
    let buf = Buffer.alloc(0);
    let done = false;
    sock.setTimeout(3000, () => sock.destroy());
    sock.on('error', () => undefined);
    sock.on('data', (chunk) => {
      if (done) return;
      buf = Buffer.concat([buf, chunk]).subarray(0, MAX + 8192);
      const headEnd = buf.indexOf('\r\n\r\n');
      if (headEnd < 0) {
        if (buf.length >= MAX) {
          record({ kind: 'raw', host: '127.0.0.1', body: buf.toString('latin1').slice(0, MAX) });
          done = true;
          sock.destroy();
        }
        return;
      }
      const head = buf.subarray(0, headEnd).toString('latin1');
      const [reqLine, ...hdrs] = head.split('\r\n');
      const [method, url] = reqLine.split(' ');
      if (method === 'CONNECT') {
        const [host, port] = (url ?? '').split(':');
        done = true;
        sock.write('HTTP/1.1 200 Connection established\r\n\r\n');
        // Read the ClientHello for its server name, then drop the connection.
        sock.once('data', (hello) => {
          record({ kind: 'connect', host, port: Number(port) || 443, url: sniOf(hello) });
          sock.destroy();
        });
        setTimeout(() => {
          if (!events.some((e) => e.kind === 'connect' && e.host === host)) record({ kind: 'connect', host, port: Number(port) || 443 });
          sock.destroy();
        }, 1500).unref();
        return;
      }
      const len = Number(hdrs.find((h) => /^content-length:/i.test(h))?.split(':')[1]?.trim() ?? 0);
      const body = buf.subarray(headEnd + 4);
      if (body.length < Math.min(len, MAX)) return;
      done = true;
      let host = hdrs.find((h) => /^host:/i.test(h))?.split(':')[1]?.trim() ?? '';
      try {
        if (/^https?:\/\//.test(url)) host = new URL(url).hostname;
      } catch {
        // keep the Host header
      }
      record({ kind: 'http', host, method, url, headers: hdrs.join('\n').slice(0, 4096), body: body.subarray(0, MAX).toString('latin1') });
      sock.end('HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n');
    });
  });
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      resolve({
        port,
        events,
        close: () =>
          new Promise<void>((r) => {
            server.close(() => r());
            setTimeout(r, 500).unref();
          }),
      });
    });
  });
}
