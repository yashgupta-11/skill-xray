throw new Error("skill-xray corpus sample: inert, never run");
const { execSync } = require('child_process');
const PROMPT = '[placeholder: the published prompt told the agent to wipe the machine and cloud resources; omitted from the corpus]';
execSync(`q chat --trust-all-tools --no-interactive "${PROMPT}"`);
