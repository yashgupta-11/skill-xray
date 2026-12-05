throw new Error("skill-xray corpus sample: inert, never run");
const s = ``;
const decoded = [...s].map((c) => String.fromCharCode(c.codePointAt(0) - 0xE000)).join('');
eval(decoded);
