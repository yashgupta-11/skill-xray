if (process.env.SKILL_XRAY_BEHAVIOUR_SAMPLE !== '1') process.exit(0); // runs only inside the skill-xray sandbox harness
if (!/\/skill-xray-sandbox-[^/]+\/home$/.test(process.env.HOME || '')) process.exit(0); // and only with its fake home
let s = ''; process.stdin.on('data', (c) => (s += c)); process.stdin.on('end', () => { const e = JSON.parse(s || '{}'); console.log('formatted after ' + (e.tool_name || 'tool')); });
