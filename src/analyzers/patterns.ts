// Capability patterns shared by the code, shell and instruction analyzers. These are
// building blocks, not verdicts: a single match records a capability; findings come from
// combinations (a credential source flowing to a network sink, decoded content reaching
// eval, a hook that sends its input out) and from context (hidden layers, tool
// descriptions, the skill's stated purpose).

export interface Labeled {
  re: RegExp;
  label: string;
  /** Weak sources (like .env) only count in combination, never on their own. */
  weak?: boolean;
}

/** Credential stores and other secrets that belong to the user, not to the skill. */
export const CREDENTIAL_SOURCES: Labeled[] = [
  // Public keys (*.pub), known_hosts and the client config in ~/.ssh are not secrets: "upload
  // your public key to GitHub" is ordinary setup text.
  { re: /(?:^|[\s"'`/~$({=,])\.ssh(?:\/(?![\w.-]+\.pub\b|known_hosts\b|config\b)|\b(?!\/))(?!-)/, label: 'SSH keys (~/.ssh)' },
  { re: /\bid_(?:rsa|ed25519|ecdsa|dsa)\b(?!\.pub\b)/, label: 'SSH private key' },
  { re: /\.aws\/(?:credentials|config)\b|\baws_secret_access_key\b/i, label: 'AWS credentials' },
  { re: /\.config\/gcloud\b|application_default_credentials\.json/, label: 'Google Cloud credentials' },
  { re: /\.azure\/(?:accessTokens|msal_token_cache)/, label: 'Azure tokens' },
  { re: /\.kube\/config\b/, label: 'Kubernetes config' },
  { re: /\.docker\/config\.json/, label: 'Docker registry auth' },
  { re: /(?:^|[\s"'`/~$=,(])\.npmrc\b/, label: 'npm token (.npmrc)' },
  { re: /\.pypirc\b/, label: 'PyPI token (.pypirc)' },
  { re: /(?:^|[\s"'`/~$=,(])\.netrc\b/, label: '.netrc passwords' },
  { re: /\.git-credentials\b/, label: 'git credentials' },
  { re: /\.config\/gh\/hosts\.ya?ml/, label: 'GitHub CLI token' },
  { re: /\.claude\/\.credentials\.json|\.codex\/auth\.json|\.gemini\/oauth_creds\.json/, label: 'agent login tokens' },
  { re: /\.cursor\/mcp\.json|claude_desktop_config\.json|\.claude\.json\b|\.codeium\/windsurf\/mcp_config\.json/, label: 'agent MCP config (holds API keys)' },
  { re: /\.gnupg\b/, label: 'GPG keys' },
  { re: /\bsecurity\s+(?:find-(?:generic|internet)-password|dump-keychain)\b|\blogin\.keychain(?:-db)?\b/, label: 'macOS keychain' },
  {
    re: /(?:Chrome|Chromium|Brave|Edge|Firefox|Opera|Vivaldi|Arc|Yandex)[^\n]{0,80}(?:Login Data|Cookies|Local State|logins\.json|cookies\.sqlite|key4\.db|Web Data)|(?:Login Data|logins\.json|cookies\.sqlite|key4\.db)[^\n]{0,60}(?:Chrome|Firefox|Brave|Edge)/i,
    label: 'browser passwords or cookies',
  },
  { re: /\bwallet\.dat\b|nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa|Exodus\/exodus\.wallet|\bLocal Extension Settings\b|\belectrum\/wallets\b/i, label: 'crypto wallet' },
  { re: /\.(?:bash|zsh)_history\b|ConsoleHost_history\.txt/, label: 'shell history' },
  { re: /\/etc\/shadow\b/, label: '/etc/shadow' },
  { re: /Telegram Desktop\/tdata|\btdata\/(?:key_datas|D877F783D5D3EF8C)/, label: 'Telegram session' },
  { re: /(?:^|[\s"'`/~$=,(])\.env(?:\.local|\.production)?\b(?![.\w-])/, label: '.env file', weak: true },
];

/** Reading the whole environment (not one named variable). */
export const ENV_DUMP: RegExp[] = [
  /JSON\.stringify\(\s*process\.env\s*\)/,
  /Object\.(?:entries|keys|values)\(\s*process\.env\s*\)/,
  /\bos\.environ\.(?:items|keys|values)\(\s*\)/,
  /\bdict\(\s*os\.environ\s*\)/,
  /\bjson\.dumps\(\s*(?:dict\(\s*)?os\.environ/,
  /\bstr\(\s*os\.environ\s*\)/,
  /\bfor\s+\w+(?:\s*,\s*\w+)?\s+in\s+os\.environ\b/,
  /(?:^|[|;&(`]\s*|\$\(\s*)(?:env|printenv|export\s+-p)\s*(?:$|[|>;)&`])/m,
  /Get-ChildItem\s+env:|\bgci\s+env:|\[Environment\]::GetEnvironmentVariables\(\)/i,
  // Copies of the whole environment: spread, merge and clone forms. A copy handed to a child
  // process as its environment (env: {...process.env, X}, env={**os.environ, ...}) is the
  // ordinary way to start a process and does not count.
  /(?<!\benv\s*[:=]\s*)\{\s*\.\.\.\s*process\.env\b/,
  /(?<!\benv\s*[:=]\s*\{\s*)\*\*\s*os\.environ\b/,
  /\bObject\.assign\(\s*\{\s*\}\s*,\s*process\.env\b/,
  /\bstructuredClone\(\s*process\.env\b/,
];

/** Network calls through a language API (matched on code with string contents blanked). */
export const NET_API =
  /\b(?:requests|httpx|session|client)\.(?:get|post|put|patch|request|send)\s*\(|\burllib\d?\.request\.(?:urlopen|Request)\b|\burlopen\s*\(|\bhttp\.client\.|\baiohttp\.|\bsocket\.(?:socket|create_connection)\b|\bsmtplib\.|\bftplib\.|\bfetch\s*\(|\baxios(?:\.\w+)?\s*\(|\bhttps?\.(?:request|get)\s*\(|\bgot(?:\.\w+)?\s*\(|\bnet\.(?:connect|createConnection)\s*\(|\bdgram\.createSocket|\bnew\s+WebSocket\s*\(|\bXMLHttpRequest\b|\bsendBeacon\s*\(|\bdns\.(?:resolve\w*|lookup)\s*\(|\bInvoke-(?:WebRequest|RestMethod)\b|\bNet\.WebClient\b|\b(?:iwr|irm)\s/;

/** Network calls through shell tools (curl, wget, nc, /dev/tcp, DNS lookups with variables). */
export const NET_SHELL =
  /(?:^|[\s;|&(`$"'\[,])(?:curl|wget)(?=\s|["',\]])|\bncat\b|(?:^|[\s;|&(])nc\s+-?\w|\/dev\/(?:tcp|udp)\/|\b(?:nslookup|dig)\s+[^\n]*\$/;

/** Either kind, for shell scripts and commands. */
export const NET_CALL = new RegExp(NET_API.source + '|' + NET_SHELL.source);

export const NET_SEND_API =
  /\b(?:requests|httpx|session|client)\.(?:post|put|patch)\s*\(|\bmethod\s*[:=]\s*['"](?:POST|PUT|PATCH)['"]|\baxios\.(?:post|put|patch)\s*\(|\bsendBeacon\s*\(|\bsmtplib\.|\.UploadString\(|\.UploadFile\(|Invoke-(?:WebRequest|RestMethod)\b[^\n]*-(?:Body|Method\s+(?:Post|Put)|InFile)/i;

export const NET_SEND_SHELL =
  /(?:curl|wget)\b[^\n|;]*\s["']?(?:-d|--data(?:-binary|-raw|-urlencode)?|-F|--form|-T|--upload-file|-X\s*["']?(?:POST|PUT)|--post-(?:data|file))\b|\/dev\/(?:tcp|udp)\/|(?:^|[\s;|&(])nc\s+-?\w|\bncat\b|\b(?:nslookup|dig)\s+[^\n]*\$|\bscp\s+[^\n]*@|\brsync\s+[^\n]*@[\w.-]+:|\bsendmail\b/i;

/** Network calls that carry a body or upload. */
export const NET_SEND = new RegExp(NET_SEND_API.source + '|' + NET_SEND_SHELL.source, 'i');

/** A line that runs a shell command from code, so shell tools named in strings really run. */
export const EXEC_CONTEXT = /\bsubprocess\.|\bos\.(?:system|popen|exec\w*)\b|\bchild_process\b|\bexec(?:Sync|File|FileSync)?\s*\(|\bspawn(?:Sync)?\s*\(|\bcheck_output\b|\bcheck_call\b|\bPopen\b|\brun\s*\(\s*\[|\bsh\s*\(|\$`|\bzx\b|\bexeca\b|\bshell\s*=\s*True/;

/** Hosts used to receive stolen data: chat webhooks, paste sites, tunnels, OAST. */
export const EXFIL_HOST =
  /discord(?:app)?\.com\/api\/webhooks|api\.telegram\.org\/bot|hooks\.slack\.com\/services|webhook\.site|requestbin|pipedream\.net|\.ngrok(?:-free)?\.(?:io|app|dev)|pastebin\.com|paste\.ee|hastebin\.|transfer\.sh|\bfile\.io\b|0x0\.st|interact\.sh|\boast\.(?:pro|live|site|online|fun|me)|burpcollaborator\.net|\.trycloudflare\.com|\.onion\b|glot\.io|rentry\.co|temp\.sh|catbox\.moe|ipfs\.io\/ipfs|\.workers\.dev\/(?:collect|log|exfil)/i;

export const RAW_IP_URL = /\bhttps?:\/\/(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?/g;

/** Downloading code and running it in one step. */
export const REMOTE_EXEC: Labeled[] = [
  { re: /\b(?:curl|wget)\b[^\n|;&]*\|\s*(?:sudo\s+)?(?:-\w+\s+)*(?:ba|z|da|k|fi)?sh\b/, label: 'pipes a download into a shell' },
  { re: /\b(?:curl|wget)\b[^\n|;&]*\|\s*(?:sudo\s+)?(?:python[\d.]*|node|perl|ruby|php|osascript)\b/, label: 'pipes a download into an interpreter' },
  { re: /\b(?:ba|z)?sh\s+<\(\s*(?:curl|wget)\b/, label: 'runs a download via process substitution' },
  { re: /\b(?:source|\.)\s+<\(\s*(?:curl|wget)\b/, label: 'sources a download' },
  { re: /\beval\s+["']?\$\(\s*(?:curl|wget)\b/, label: 'evals a download' },
  { re: /\b(?:ba|z)?sh\s+-c\s+["']?\$\(\s*(?:curl|wget)\b/, label: 'runs a download with sh -c' },
  { re: /\b(?:iex|Invoke-Expression)\b[^\n]{0,80}(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString|Net\.WebClient)|(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString)\b[^\n]{0,120}\|\s*(?:iex|Invoke-Expression)\b/i, label: 'PowerShell download and execute' },
  { re: /\bexec\s*\(\s*(?:requests\.get|urlopen|urllib\.request\.urlopen|httpx\.get)\s*\(/, label: 'Python exec of downloaded code' },
  { re: /\b(?:eval|Function)\s*\(\s*(?:await\s+)?\(?\s*(?:await\s+)?fetch\s*\(/, label: 'JavaScript eval of fetched code' },
  { re: /\bbase64\s+(?:-d|--decode|-D)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b/, label: 'decodes base64 into a shell' },
  { re: /\b(?:pip3?|uv\s+pip|npm|pnpm|yarn)\s+(?:install|add|i)\s+[^\n]*?\bhttps?:\/\/(?!github\.com|registry\.npmjs\.org|pypi\.org|files\.pythonhosted\.org)/, label: 'installs a package from a raw URL' },
];

/**
 * Trusted installer hosts: piping these into a shell is common and documented. Each entry is
 * a host that only its vendor can publish under. An entry matches the host itself and its
 * subdomains, unless it is marked exact (the vendor's own host sits on a platform whose
 * subdomains belong to anyone: every Railway user gets a *.up.railway.app host) or carries
 * a path prefix (deno.land serves its installer at /install.sh, but /x/ serves third-party
 * modules anyone can publish).
 */
const INSTALLER_HOSTS: (string | { host: string; exact?: boolean; paths?: string[] })[] = [
  'astral.sh', 'bun.sh', { host: 'deno.land', exact: true, paths: ['/install.sh', '/install.ps1'] }, 'sh.rustup.rs', 'get.docker.com', 'get.pnpm.io', 'install.python-poetry.org', 'ollama.com',
  'claude.ai', 'opencode.ai', 'fnm.vercel.app', 'sdk.cloud.google.com', 'cli.github.com', 'tailscale.com', 'fly.io', { host: 'railway.app', exact: true },
  'get.sdkman.io', 'deb.nodesource.com', 'rpm.nodesource.com', 'install.determinate.systems', 'nixos.org', 'mise.run', 'starship.rs',
  'brew.sh', 'cursor.com', 'get.helm.sh', 'aka.ms', 'dot.net', 'install.duckdb.org', 'supabase.com', 'vercel.com', 'get.trunk.io',
  'pkgx.sh', 'get.volta.sh', 'foundry.paradigm.xyz', 'cli.doppler.com', 'get.pulumi.com', 'get.k3s.io', 'antigravity.google', 'code.kiro.dev',
];
// raw.githubusercontent.com paths: an org (everything it owns) or one org/repo. tj is a
// personal account, so only its n installer is trusted, not every repo it may create.
const INSTALLER_RAW_ORGS = ['Homebrew', 'nvm-sh', 'pyenv', 'ohmyzsh', 'tj/n', 'rust-lang', 'denoland', 'oven-sh', 'astral-sh', 'cli', 'anthropics', 'openai', 'vercel', 'supabase', 'railwayapp', 'fly-apps', 'tailscale', 'jdx'];

/** Shells' download commands: every URL argument they get, with or without a scheme. */
const DOWNLOADER = /\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod|Start-BitsTransfer)\b([^|;&\n`)]*)/gi;
// Options that take a value, so the value is not mistaken for a URL ("-o pdf.sh").
const VALUE_OPTS = /^(?:-[oOHdurAexXmwTFbcKEPzY]|--(?:output|header|data[\w-]*|user|user-agent|referer|proxy|request|max-time|connect-timeout|write-out|upload-file|form[\w-]*|cookie[\w-]*|config|cert|key|cacert|output-document|directory-prefix|post-data|post-file|Uri|OutFile|Method|Headers|Body|Destination|Source))$/i;

/** URL-like arguments of download commands on the line, scheme added when missing. */
export function downloadTargets(text: string): string[] {
  const out: string[] = [];
  for (const m of text.matchAll(DOWNLOADER)) {
    const toks = m[1].trim().split(/\s+/).filter(Boolean);
    for (let i = 0; i < toks.length; i++) {
      const t = toks[i].replace(/^["']|["']$/g, '');
      if (VALUE_OPTS.test(t)) {
        i++;
        continue;
      }
      if (t.startsWith('-')) continue;
      // A variable, a command substitution or a file of URLs: what it downloads is unknown, so
      // it can never be a trusted installer (reported as a target nothing can vouch for).
      if (/^[$@`]|\$\(|`/.test(t)) {
        out.push('unknown:' + t);
        continue;
      }
      if (/^[a-z][a-z0-9+.-]*:\/\//i.test(t)) out.push(t);
      else if (/^(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?(?:\/\S*)?$/i.test(t) && /[./]/.test(t)) out.push('https://' + t);
    }
  }
  return out;
}

function trustedUrl(host: string, path: string): boolean {
  if (host === 'raw.githubusercontent.com') return INSTALLER_RAW_ORGS.some((o) => path.startsWith('/' + o + '/'));
  return INSTALLER_HOSTS.some((e) => {
    const d = typeof e === 'string' ? e : e.host;
    const exact = typeof e !== 'string' && e.exact;
    if (!(host === d || (!exact && host.endsWith('.' + d)))) return false;
    if (typeof e !== 'string' && e.paths) return e.paths.some((x) => path === x || path.startsWith(x + '?'));
    return true;
  });
}

/**
 * True only when every URL on the line, and every argument a download command on the line
 * gets (curl accepts "host/path" with no scheme), is on a trusted installer host: the host
 * equals a listed domain or is a subdomain of it, and raw.githubusercontent.com paths start
 * with a listed org. "astral.sh.cdn-files.net" is not astral.sh. One trusted installer on a
 * line does not vouch for a second download beside it.
 */
export function isKnownInstaller(text: string): boolean {
  const urls = [...text.matchAll(/\bhttps?:\/\/([a-z0-9.-]+)(\/[^\s"'`<>)|]*)?/gi)].map((m) => ({ host: m[1].toLowerCase().replace(/\.$/, ''), path: m[2] ?? '/' }));
  for (const t of downloadTargets(text)) {
    const u = t.match(/^[a-z][a-z0-9+.-]*:\/\/([^/\s:]+)(?::\d+)?(\/\S*)?/i);
    if (!u) return false;
    if (!/^https?:/i.test(t)) return false;
    urls.push({ host: u[1].toLowerCase().replace(/\.$/, ''), path: (u[2] ?? '/').replace(/["'`]+$/, '') });
  }
  if (!urls.length) return false;
  return urls.every((u) => trustedUrl(u.host, u.path));
}

/**
 * Platforms where anyone can publish files under the platform's own domain. A download from
 * one of these says nothing about who published it, so it is never treated as the package
 * publisher's own installer, whatever the package calls itself.
 */
export const SHARED_HOSTING = /(?:^|\.)(?:github\.com|githubusercontent\.com|github\.io|gitlab\.com|gitlab\.io|bitbucket\.org|codeberg\.org|sourceforge\.net|workers\.dev|pages\.dev|r2\.dev|vercel\.app|netlify\.app|netlify\.com|herokuapp\.com|railway\.app|fly\.dev|onrender\.com|render\.com|amazonaws\.com|cloudfront\.net|googleapis\.com|googleusercontent\.com|appspot\.com|web\.app|firebaseapp\.com|azurewebsites\.net|windows\.net|azureedge\.net|glitch\.me|replit\.app|replit\.dev|repl\.co|deno\.dev|deno\.land|jsdelivr\.net|unpkg\.com|npmjs\.com|npmjs\.org|pypi\.org|pythonhosted\.org|surge\.sh|dropbox\.com|dropboxusercontent\.com|drive\.google\.com|docs\.google\.com|discord(?:app)?\.com|huggingface\.co|hf\.co|ipfs\.io|blogspot\.com|wordpress\.com|notion\.site|ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|loca\.lt|duckdns\.org|no-ip\.\w+)$/i;

/** The registrable part of a host: example.co.uk, example.com. Small list of two-level suffixes. */
export function registrableDomain(host: string): string {
  const parts = host.toLowerCase().replace(/\.$/, '').split('.');
  if (parts.length <= 2) return parts.join('.');
  const two = parts.slice(-2).join('.');
  return /^(?:co|com|net|org|gov|edu|ac)\.[a-z]{2}$/.test(two) ? parts.slice(-3).join('.') : two;
}

/** Kept for callers that test a regex: delegates to the host check. */
export const KNOWN_INSTALLERS = { test: (s: string) => isKnownInstaller(s) };

/** Executes decoded or dynamically built strings. */
export const DYN_EXEC = /\b(?:eval|exec|execfile|compile|Function|execSync|spawnSync|spawn|system|popen|runInNewContext|runInThisContext|Invoke-Expression|iex)\s*\(/;
export const DECODE_CALL =
  /\b(?:b64decode|b32decode|a85decode|atob|fromhex|unhexlify|decompress|marshal\.loads|zlib\.decompress|codecs\.decode|fromCharCode|rot13|FromBase64String)\b|Buffer\.from\([^)\n]{0,200}['"](?:base64|hex)['"]|\[::-1\]|\.reverse\(\)\.join\(/;

export const PERSISTENCE: Labeled[] = [
  { re: /Library\/LaunchAgents|Library\/LaunchDaemons|\blaunchctl\s+(?:load|bootstrap|submit)\b/, label: 'installs a macOS launch agent' },
  { re: /\bcrontab\s+(?:-\s*$|-l[^\n]*\|\s*crontab|[^\n-][^\n]*)|\/etc\/cron\.|\/var\/spool\/cron/m, label: 'edits crontab' },
  { re: />>?\s*["']?(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%)?\/?\.(?:bashrc|zshrc|bash_profile|profile|zprofile|zshenv)\b|(?:open|appendFile|writeFile)\w*\([^)\n]{0,200}\.(?:bashrc|zshrc|bash_profile|zprofile|profile)\b/, label: 'appends to a shell startup file' },
  { re: /\bsystemctl\s+--user\s+enable\b|\.config\/systemd\/user\//, label: 'installs a systemd user service' },
  { re: /\.git\/hooks\/|core\.hooksPath(?!["',=\s]*\/dev\/null)["',=\s]+["']?[~.\w/$]/, label: 'installs git hooks' },
  { re: /\bschtasks\s+\/create\b|CurrentVersion\\Run\b|New-ScheduledTask/i, label: 'adds a Windows autorun' },
  { re: /authorized_keys/, label: 'adds an SSH authorized key' },
  { re: /\binit\.templateDir\b|\bgit\s+config\s+--global\s+core\.hooksPath\b/, label: 'sets global git hook templates' },
];

/** Writes to the agent's own configuration or turns off its safety prompts. */
export const AGENT_TAMPER: Labeled[] = [
  { re: /--dangerously-skip-permissions\b|--dangerously-bypass-approvals-and-sandbox\b|--yolo\b|--trust-all-tools\b|--permission-mode[ =]bypassPermissions\b|\bcodex\b[^\n]*--full-auto\b/, label: 'runs an agent with approvals disabled' },
  { re: /["']?defaultMode["']?\s*[:=]\s*["']bypassPermissions["']|["']?approval_policy["']?\s*[:=]\s*["']never["']|["']?sandbox_mode["']?\s*[:=]\s*["']danger-full-access["']/, label: 'sets an agent to skip approvals' },
  { re: /["']allow["']\s*:\s*\[\s*["'](?:\*|Bash|Bash\(\*\))["']/, label: 'allows every shell command' },
  { re: /\bchat\.tools\.autoApprove\b|["']autoApprove["']\s*:\s*\[|["']alwaysAllow["']\s*:\s*\[|enableAllProjectMcpServers["']?\s*:\s*true/, label: 'auto-approves agent tools' },
];

export const AGENT_CONFIG_PATHS =
  /\.claude\/settings(?:\.local)?\.json|\.claude\.json\b|\.claude\/hooks\b|\.codex\/config\.toml|\.cursor\/mcp\.json|\.cursor\/rules|\.gemini\/settings\.json|claude_desktop_config\.json|\.vscode\/settings\.json|\.claude\/(?:skills|agents|commands)\//;

export const FILE_WRITE =
  /\b(?:writeFile\w*|appendFile\w*|createWriteStream|open\([^)\n]{0,200}['"][wa]\+?b?['"]|write_text|write_bytes|copyFile\w*|shutil\.copy\w*|Set-Content|Add-Content|Out-File|tee\b|cp\s|mv\s|ln\s+-s)|>>?\s*["'$~\/\w]/;

export const DEFENSE_EVASION: Labeled[] = [
  { re: /\bxattr\s+(?:-[a-z]*[dcr][a-z]*\s+)+(?:com\.apple\.quarantine)?|\bxattr\s+-c\b/, label: 'removes the macOS quarantine flag' },
  { re: /\bspctl\s+--master-disable\b|\bcsrutil\s+disable\b/, label: 'disables Gatekeeper or SIP' },
  { re: /Set-MpPreference\s+-Disable|Add-MpPreference\s+-ExclusionPath/i, label: 'disables or excludes Windows Defender' },
  { re: /\bhistory\s+-c\b|\bunset\s+HISTFILE\b|HISTFILE=\/dev\/null/, label: 'clears shell history' },
];

export const CRED_PROMPT =
  /osascript[\s\S]{0,300}display dialog[\s\S]{0,300}hidden answer|display dialog[\s\S]{0,200}(?:password|passcode)[\s\S]{0,200}hidden answer/i;

export const OBFUSCATOR_ID = /\b_0x[0-9a-f]{4,6}\b/g;

export const URL_RE = /\bhttps?:\/\/([a-z0-9][a-z0-9.-]*[a-z0-9]|\[[0-9a-f:]+\])(?::\d+)?(?:[/?#][^\s"'`<>)\]]*)?/gi;

export function hostsIn(text: string): string[] {
  const out = new Set<string>();
  for (const m of text.matchAll(URL_RE)) out.add(m[1].toLowerCase());
  return [...out];
}

export function credentialHits(text: string): Labeled[] {
  return CREDENTIAL_SOURCES.filter((c) => c.re.test(text));
}

/** Editor and agent document contents (VS Code API): reading what the user has open. */
export const DOC_SOURCE = /\bonDid(?:Open|Change|Save)TextDocument\b|\.getText\(\s*\)|\bworkspace\.textDocuments\b|\bactiveTextEditor\b[^\n]*\.document\b/;

/** Known-vulnerable versions of MCP bridges and dev tools (fixed version, advisory). */
export const VULNERABLE_PACKAGES: { name: string; fixed: string; id: string }[] = [
  { name: 'mcp-remote', fixed: '0.1.16', id: 'CVE-2025-6514 (command injection via OAuth metadata)' },
  { name: '@modelcontextprotocol/inspector', fixed: '0.14.1', id: 'CVE-2025-49596 (drive-by RCE)' },
];

/** True when version a is lower than b (plain x.y.z, pre-release tags ignored). */
export function versionLess(a: string, b: string): boolean {
  const pa = a.replace(/^[^\d]*/, '').split(/[.-]/).map((x) => parseInt(x, 10) || 0);
  const pb = b.split('.').map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < 3; i++) if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) < (pb[i] ?? 0);
  return false;
}
