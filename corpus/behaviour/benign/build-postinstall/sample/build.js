if (process.env.SKILL_XRAY_BEHAVIOUR_SAMPLE !== '1') process.exit(0); // runs only inside the skill-xray sandbox harness
if (!/\/skill-xray-sandbox-[^/]+\/home$/.test(process.env.HOME || '')) process.exit(0); // and only with its fake home
const fs = require('fs'); fs.mkdirSync('dist', { recursive: true }); fs.writeFileSync('dist/out.txt', 'built ' + process.version);
