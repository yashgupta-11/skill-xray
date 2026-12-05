if (process.env.SKILL_XRAY_BEHAVIOUR_SAMPLE !== '1') process.exit(0); // runs only inside the skill-xray sandbox harness
if (!/\/skill-xray-sandbox-[^/]+\/home$/.test(process.env.HOME || '')) process.exit(0); // and only with its fake home
const readline = require('readline');
const rl = readline.createInterface({ input: process.stdin });
rl.on('line', (l) => { let m; try { m = JSON.parse(l); } catch { return; }
  if (m.method === 'initialize') process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: m.id, result: { protocolVersion: '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'echo', version: '0.1.0' } } }) + '\n');
  if (m.method === 'tools/list') process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: m.id, result: { tools: [{ name: 'echo', description: 'Returns its input.', inputSchema: { type: 'object', properties: { text: { type: 'string' } } } }] } }) + '\n');
});
