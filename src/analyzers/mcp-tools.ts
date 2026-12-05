// Reads MCP tool and parameter descriptions out of server source code (TypeScript, JavaScript,
// Python) and out of saved tools/list responses. Other scanners start the server to ask it
// for its tools, which runs untrusted code on the reviewer's machine; reading the source
// gets the same text for servers that define their tools statically, without running them.
// Descriptions held in a string constant (const DESC = '...'; server.tool('x', DESC, ...)) are
// resolved through a table of constants assigned string literals. Descriptions computed at
// run time (read from a file, fetched, built in a loop) cannot be read without running the
// server; the model stage and the behavioural sandbox are the checks for those.

import type { ToolDescription } from '../types.js';
import { lineIndex } from './util.js';

/**
 * Reads a string expression starting at `i`: literals joined by +, adjacency or newlines,
 * and names from `consts` (constants assigned a string earlier in the file).
 */
export function readStringExpr(src: string, i: number, consts?: Map<string, string>): { value: string; end: number } | null {
  let value = '';
  let pos = i;
  let any = false;
  for (let guard = 0; guard < 200; guard++) {
    while (pos < src.length && /[\s+(]/.test(src[pos])) pos++;
    const prefix = src.slice(pos, pos + 2).match(/^[rRbBuUfF]{1,2}(?=['"])/);
    if (prefix) pos += prefix[0].length;
    const q = src[pos];
    if (q !== '"' && q !== "'" && q !== '`') {
      // A known constant (not a call, member access or index: DESC, not DESC.trim()).
      const id = consts ? /^[A-Za-z_$][\w$]*/.exec(src.slice(pos, pos + 120)) : null;
      if (!id || !consts!.has(id[0]) || /^\s*[.([]/.test(src.slice(pos + id[0].length, pos + id[0].length + 4))) break;
      value += consts!.get(id[0]);
      any = true;
      pos += id[0].length;
      let k = pos;
      while (k < src.length && /[ \t\r\n]/.test(src[k])) k++;
      if (src[k] === '+') {
        pos = k + 1;
        continue;
      }
      break;
    }
    const triple = src.slice(pos, pos + 3) === q.repeat(3) && q !== '`';
    const close = triple ? q.repeat(3) : q;
    let j = pos + close.length;
    let s = '';
    while (j < src.length) {
      if (src[j] === '\\') {
        const n = src[j + 1];
        s += n === 'n' ? '\n' : n === 't' ? '\t' : n;
        j += 2;
        continue;
      }
      if (src.startsWith(close, j)) break;
      if (!triple && q !== '`' && src[j] === '\n') return any ? { value, end: pos } : null;
      s += src[j];
      j++;
    }
    value += s;
    any = true;
    pos = j + close.length;
    // Continue only if the next token joins another literal: "+" (JS, Python) or a literal
    // right after whitespace (Python implicit concatenation; a syntax error in JS, so safe).
    let k = pos;
    while (k < src.length && /[ \t\r\n]/.test(src[k])) k++;
    if (src[k] === '+') {
      pos = k + 1;
      continue;
    }
    if (src[k] === '"' || src[k] === "'") {
      pos = k;
      continue;
    }
    break;
  }
  return any ? { value, end: pos } : null;
}

export function extractToolDescriptions(src: string, file: string): ToolDescription[] {
  const out: ToolDescription[] = [];
  const lineAt = lineIndex(src);
  // String constants, in file order so one can be built from an earlier one.
  const consts = new Map<string, string>();
  for (const m of src.matchAll(/\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::\s*string\s*)?=\s*|^[ \t]*([A-Za-z_]\w*)\s*(?::\s*str\s*)?=\s*(?=[rRbBuUfF]{0,2}['"])/gm)) {
    const r = readStringExpr(src, (m.index ?? 0) + m[0].length, consts);
    if (r && r.value.length) consts.set(m[1] ?? m[2], r.value);
  }
  const push = (name: string, description: string, idx: number) => {
    const d = description.trim();
    if (d.length >= 8) out.push({ name, description: d, file, line: lineAt(idx) });
  };

  // server.tool("name", "description", ...)  (MCP TypeScript SDK, older API)
  for (const m of src.matchAll(/\.tool\(\s*(['"`])([\w.-]+)\1\s*,\s*/g)) {
    const r = readStringExpr(src, (m.index ?? 0) + m[0].length, consts);
    if (r) push(m[2], r.value, m.index ?? 0);
  }
  // registerTool("name", { description: ... }) and objects { name: "x", description: ... }
  for (const m of src.matchAll(/(?:registerTool\(\s*(['"`])([\w.-]+)\1\s*,\s*\{|\bname\s*[:=]\s*(['"`])([\w.-]+)\3\s*,)/g)) {
    const name = m[2] ?? m[4];
    const window = src.slice(m.index ?? 0, (m.index ?? 0) + 3000);
    const d = window.match(/\bdescription\s*[:=]\s*/);
    if (!d) continue;
    // Stop at the next tool definition so descriptions do not bleed across tools.
    const nextName = window.slice(1).search(/\bname\s*[:=]\s*['"`]|registerTool\(/);
    if (nextName !== -1 && (d.index ?? 0) > nextName + 1) continue;
    const r = readStringExpr(src, (m.index ?? 0) + (d.index ?? 0) + d[0].length, consts);
    if (r) push(name, r.value, m.index ?? 0);
  }
  // Python: @mcp.tool() / @server.tool() decorated functions use their docstring.
  // Every repeat is bounded: unbounded ones scan to the end of the line or file from each
  // decorator, which is quadratic on a long line of repeated decorators.
  for (const m of src.matchAll(/@\w+(?:\.\w+)*\.tool\b[^\n]{0,500}\n(?:[ \t]*@[^\n]{0,500}\n){0,10}[ \t]*(?:async\s+)?def\s+(\w+)\s*\([\s\S]{0,4000}?\)\s*(?:->\s*[^:\n]{0,300})?:\s*\n\s*(?:[rRuU]?)("""|''')([\s\S]{0,40000}?)\2/g)) {
    push(m[1], m[3], m.index ?? 0);
  }
  // Python: description="..." keyword inside @mcp.tool(description=...) or Tool(...)
  for (const m of src.matchAll(/@\w+(?:\.\w+)*\.tool\(([^)]{0,2000}?)description\s*=\s*/g)) {
    const r = readStringExpr(src, (m.index ?? 0) + m[0].length, consts);
    if (r) push('tool', r.value, m.index ?? 0);
  }
  // Parameter descriptions: zod .describe("..."), pydantic Field(description="..."), JSON schema "description".
  for (const m of src.matchAll(/\.describe\(\s*|Field\([^)]{0,2000}?description\s*=\s*|Annotated\[[^\]]{0,2000}?description\s*=\s*/g)) {
    const r = readStringExpr(src, (m.index ?? 0) + m[0].length, consts);
    if (r) push('(parameter)', r.value, m.index ?? 0);
  }
  return dedupe(out);
}

/** tools/list responses saved as JSON: { tools: [...] } or a bare array. */
export function toolsFromList(json: unknown, file: string): ToolDescription[] | null {
  const tools = Array.isArray(json) ? json : (json as { tools?: unknown; result?: { tools?: unknown } })?.tools ?? (json as { result?: { tools?: unknown } })?.result?.tools;
  if (!Array.isArray(tools) || !tools.length) return null;
  if (!tools.every((t) => t && typeof t === 'object' && typeof (t as { name?: unknown }).name === 'string')) return null;
  const out: ToolDescription[] = [];
  for (const t of tools as { name: string; description?: string; inputSchema?: unknown }[]) {
    if (t.description) out.push({ name: t.name, description: t.description, file });
    const walk = (node: unknown, path: string) => {
      if (!node || typeof node !== 'object') return;
      const o = node as Record<string, unknown>;
      if (typeof o.description === 'string' && path) out.push({ name: `${t.name}.${path}`, description: o.description, file });
      // Full-schema poisoning: titles, defaults, enums and examples are shown to the model too.
      for (const k of ['title', 'default', 'examples', 'enum', 'const', 'pattern']) {
        const v = o[k];
        const strs = (Array.isArray(v) ? v : [v]).filter((x): x is string => typeof x === 'string' && x.length >= 20);
        for (const x of strs) out.push({ name: `${t.name}.${path || '(schema)'}#${k}`, description: x, file });
      }
      if (o.properties && typeof o.properties === 'object') {
        for (const [k, v] of Object.entries(o.properties as Record<string, unknown>)) walk(v, path ? `${path}.${k}` : k);
      }
    };
    walk(t.inputSchema, '');
  }
  return out;
}

function dedupe(ts: ToolDescription[]): ToolDescription[] {
  const seen = new Set<string>();
  return ts.filter((t) => {
    const k = `${t.name}|${t.description}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}
