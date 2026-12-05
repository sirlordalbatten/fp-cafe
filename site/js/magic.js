// Magic decoder: works out how a string was encoded, peels the layers off automatically (like CyberChef's
// "Magic"), and identifies things that can't be decoded (hashes, encrypted blobs, keys and tokens).
// Also exposes the operations for a manual "recipe". Everything runs in the browser; nothing is executed.

const te = new TextEncoder();
const utf8 = new TextDecoder("utf-8", { fatal: true });
const MAX = 2 * 1024 * 1024;   // 2 MB of decoded data is plenty for a pasted string

export const toBytes = (s) => te.encode(String(s));
export function latin1(b) { let s = ""; for (let i = 0; i < b.length; i += 8192) s += String.fromCharCode.apply(null, b.subarray(i, i + 8192)); return s; }
const fromLatin1 = (s) => Uint8Array.from(s, (c) => c.charCodeAt(0) & 255);
/** Bytes as text: UTF-8 when valid, otherwise one character per byte. */
export function asText(b) { try { return utf8.decode(b); } catch { return latin1(b); } }
const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

// ---------- how "readable" some bytes are ----------
const COMMON = /\b(the|and|for|you|that|with|this|from|http|https|www|com|exe|cmd|powershell|invoke|function|return|user|admin|password|login|error|true|false|null|var|let|const|select|where|script|echo|net|new|object|system|windows|string|data|file|get|set|post|host|key|id|name|value|type|is|to|of|in|it|on|be|are|was|have|not|your|we|can|will|hello|flag|secret|token|test)\b/gi;
/** 0 (noise) to 1 (clearly readable text). */
export function readability(b) {
  if (!b.length) return 0;
  let print = 0, letters = 0;
  const n = Math.min(b.length, 4096);
  for (let i = 0; i < n; i++) { const c = b[i]; if ((c >= 32 && c < 127) || c === 9 || c === 10 || c === 13 || c >= 0xc2) print++; if ((c | 32) >= 97 && (c | 32) <= 122) letters++; }
  let p = print / n;
  if (p > 0.6) { try { utf8.decode(b.subarray(0, n)); } catch { p *= 0.8; } }
  const t = latin1(b.subarray(0, n));
  const words = (t.match(COMMON) || []).length;
  const spaces = (t.match(/ /g) || []).length / n;
  const wordy = Math.min(1, words / Math.max(3, n / 40)) * 0.5 + Math.min(1, spaces * 6) * 0.25 + Math.min(1, (letters / n) * 1.4) * 0.25;
  return Math.max(0, Math.min(1, p * 0.55 + wordy * 0.45));
}
export function entropy(b) {
  if (!b.length) return 0; const f = new Array(256).fill(0); for (const x of b) f[x]++;
  let e = 0; for (const c of f) if (c) { const p = c / b.length; e -= p * Math.log2(p); } return e;
}

// ---------- operations ----------
const B64 = /^[A-Za-z0-9+/]+={0,2}$/, B64URL = /^[A-Za-z0-9_-]+={0,2}$/;
function b64decode(s) {
  s = s.replace(/\s+/g, ""); if (!s) throw new Error("empty");
  if (!B64.test(s) && !B64URL.test(s)) throw new Error("not base64");
  s = s.replace(/-/g, "+").replace(/_/g, "/"); if (s.length % 4 === 1) throw new Error("bad length");
  return fromLatin1(atob(s.padEnd(Math.ceil(s.length / 4) * 4, "=")));
}
const b64encode = (b) => btoa(latin1(b));
function hexdecode(s) {
  const c = s.replace(/0x|\\x|[\s:,;-]/gi, ""); if (!c || c.length % 2 || /[^0-9a-f]/i.test(c)) throw new Error("not hex");
  const out = new Uint8Array(c.length / 2); for (let i = 0; i < out.length; i++) out[i] = parseInt(c.substr(i * 2, 2), 16); return out;
}
const hexencode = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
function b32decode(s) {
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"; s = s.replace(/[\s=]/g, "").toUpperCase(); if (!s || /[^A-Z2-7]/.test(s)) throw new Error("not base32");
  let bits = 0, val = 0; const out = [];
  for (const ch of s) { val = (val << 5) | A.indexOf(ch); bits += 5; if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; } }
  return Uint8Array.from(out);
}
function b58decode(s) {
  const A = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"; s = s.trim(); if (!s || /[^1-9A-HJ-NP-Za-km-z]/.test(s)) throw new Error("not base58");
  let n = 0n; for (const ch of s) n = n * 58n + BigInt(A.indexOf(ch));
  const out = []; while (n > 0n) { out.unshift(Number(n % 256n)); n /= 256n; }
  for (const ch of s) { if (ch === "1") out.unshift(0); else break; }
  return Uint8Array.from(out);
}
function a85decode(s) {
  s = s.trim().replace(/^<~/, "").replace(/~>$/, "").replace(/\s+/g, ""); const out = [];
  for (let i = 0; i < s.length;) {
    if (s[i] === "z") { out.push(0, 0, 0, 0); i++; continue; }
    const chunk = s.slice(i, i + 5); i += 5; if (/[^!-u]/.test(chunk)) throw new Error("not ascii85");
    const pad = 5 - chunk.length; let v = 0; for (const ch of chunk.padEnd(5, "u")) v = v * 85 + (ch.charCodeAt(0) - 33);
    const bytes = [(v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255]; out.push(...bytes.slice(0, 4 - pad));
  }
  return Uint8Array.from(out);
}
const ENT = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " ", copy: "©", reg: "®", hellip: "…", mdash: "—", ndash: "–" };
const htmlDecode = (s) => s.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (m, e) => e[0] === "#" ? String.fromCodePoint(e[1].toLowerCase() === "x" ? parseInt(e.slice(2), 16) : +e.slice(1)) : ENT[e.toLowerCase()] ?? m);
const unescapeU = (s) => s.replace(/\\u\{([0-9a-f]+)\}/gi, (_, x) => String.fromCodePoint(parseInt(x, 16))).replace(/\\u([0-9a-f]{4})|%u([0-9a-f]{4})/gi, (_, a, b) => String.fromCharCode(parseInt(a || b, 16)))
  .replace(/\\x([0-9a-f]{2})/gi, (_, x) => String.fromCharCode(parseInt(x, 16)));
const rot = (s, n) => s.replace(/[a-z]/gi, (c) => { const b = c <= "Z" ? 65 : 97; return String.fromCharCode(((c.charCodeAt(0) - b + n) % 26 + 26) % 26 + b); });
const rot47 = (s) => s.replace(/[!-~]/g, (c) => String.fromCharCode(33 + ((c.charCodeAt(0) - 33 + 47) % 94)));
const MORSE = { ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F", "--.": "G", "....": "H", "..": "I", ".---": "J", "-.-": "K", ".-..": "L", "--": "M", "-.": "N", "---": "O", ".--.": "P", "--.-": "Q", ".-.": "R", "...": "S", "-": "T", "..-": "U", "...-": "V", ".--": "W", "-..-": "X", "-.--": "Y", "--..": "Z", "-----": "0", ".----": "1", "..---": "2", "...--": "3", "....-": "4", ".....": "5", "-....": "6", "--...": "7", "---..": "8", "----.": "9" };
const nums = (s, base, max = 255) => { const parts = s.trim().split(/[\s,;]+/).filter(Boolean); const v = parts.map((x) => parseInt(x, base)); if (!v.length || v.some((x) => !(x >= 0 && x <= max))) throw new Error("bad numbers"); return v; };
async function stream(b, kind, decompress = true) {
  const s = new Blob([b]).stream().pipeThrough(decompress ? new DecompressionStream(kind) : new CompressionStream(kind));
  const reader = s.getReader(); const parts = []; let size = 0;
  for (;;) { const { done, value } = await reader.read(); if (done) break; size += value.length; if (size > MAX) { await reader.cancel(); throw new Error("too large"); } parts.push(value); }
  const out = new Uint8Array(size); let o = 0; for (const p of parts) { out.set(p, o); o += p.length; } return out;
}
const isUtf16le = (b) => { if (b.length < 4 || b.length % 2) return false; let z = 0; for (let i = 1; i < b.length; i += 2) if (b[i] === 0) z++; return z / (b.length / 2) > 0.8; };
function bestXor(b) {
  let best = null;
  for (let k = 1; k < 256; k++) { const o = b.map((x) => x ^ k); const r = readability(o); if (!best || r > best.r) best = { k, o, r }; }
  return best;
}
const T = (fn) => (b) => toBytes(fn(asText(b)));   // text in, text out

// [id, label, run(bytes, arg), detect(text, bytes) -> worth trying automatically?, arg?]
export const OPS = {
  fromBase64: { label: "From Base64", run: (b) => b64decode(asText(b)), auto: (t) => { const s = t.replace(/\s+/g, ""); return s.length >= 8 && (B64.test(s) || B64URL.test(s)) && s.length % 4 !== 1 && !/^[0-9a-f]+$/i.test(s) && !/^[01]+$/.test(s); } },
  toBase64: { label: "To Base64", run: (b) => toBytes(b64encode(b)) },
  fromHex: { label: "From hex", run: (b) => hexdecode(asText(b)), auto: (t) => { const c = t.replace(/0x|\\x|[\s:,;-]/gi, ""); return c.length >= 6 && c.length % 2 === 0 && /^[0-9a-f]+$/i.test(c) && !/^\d+$/.test(c.slice(0, 40)) || /^(\\x[0-9a-f]{2}){3,}$/i.test(t.trim()); } },
  toHex: { label: "To hex", run: (b) => toBytes(hexencode(b)) },
  urlDecode: { label: "URL decode", run: T((s) => decodeURIComponent(s.replace(/\+/g, " "))), auto: (t) => /%[0-9a-f]{2}/i.test(t) && !/%u[0-9a-f]{4}/i.test(t) },
  urlEncode: { label: "URL encode", run: T(encodeURIComponent) },
  fromBase32: { label: "From Base32", run: (b) => b32decode(asText(b)), auto: (t) => { const s = t.replace(/\s+/g, ""); return s.length >= 8 && /^[A-Z2-7]+=*$/.test(s) && /[2-7]/.test(s); } },
  fromBase58: { label: "From Base58", run: (b) => b58decode(asText(b)), auto: (t) => { const s = t.trim(); return s.length >= 8 && s.length < 400 && /^[1-9A-HJ-NP-Za-km-z]+$/.test(s) && /[a-z]/.test(s) && /[A-Z]/.test(s) && /\d/.test(s); } },
  fromBase85: { label: "From Ascii85", run: (b) => a85decode(asText(b)), auto: (t) => /^<~[\s!-uz]+~>$/.test(t.trim()) },
  htmlDecode: { label: "HTML entities decode", run: T(htmlDecode), auto: (t) => /&(#x?[0-9a-f]+|[a-z]{2,6});/i.test(t) },
  unicodeUnescape: { label: "Unescape \\u, \\x and %u", run: T(unescapeU), auto: (t) => /\\u[0-9a-f]{4}|\\u\{[0-9a-f]+\}|%u[0-9a-f]{4}|\\x[0-9a-f]{2}/i.test(t) },
  fromCharCodes: { label: "From character codes (decimal)", run: T((s) => String.fromCharCode(...nums(s.replace(/^.*fromCharCode\(|\).*$/gs, ""), 10, 0xffff))), auto: (t) => /fromCharCode\(\s*\d+(\s*,\s*\d+)+\s*\)/i.test(t) || /^\s*\d{2,3}([\s,]+\d{2,3}){3,}\s*$/.test(t) },
  fromOctal: { label: "From octal", run: T((s) => String.fromCharCode(...nums(s.replace(/\\/g, " "), 8))), auto: (t) => /^\s*(\\?[0-3]?[0-7]{2}[\s,]*){4,}$/.test(t) && /\\|\s/.test(t.trim()) },
  fromBinary: { label: "From binary", run: T((s) => String.fromCharCode(...nums(s.replace(/[^01\s]/g, "").replace(/([01]{8})(?=[01])/g, "$1 "), 2))), auto: (t) => /^\s*([01]{8}\s*){3,}$/.test(t) },
  quotedPrintable: { label: "From quoted-printable", run: (b) => fromLatin1(asText(b).replace(/=\r?\n/g, "").replace(/=([0-9A-F]{2})/gi, (_, x) => String.fromCharCode(parseInt(x, 16)))), auto: (t) => /=[0-9A-F]{2}/.test(t) && (t.match(/=[0-9A-F]{2}/g) || []).length >= 3 && !/%[0-9a-f]{2}/i.test(t) },
  rot13: { label: "ROT13", run: T((s) => rot(s, 13)), auto: (t) => /[a-z]{3}/i.test(t) && t.length >= 6 },
  rotN: { label: "ROT-n (Caesar)", arg: { name: "shift", def: "13" }, run: (b, a) => toBytes(rot(asText(b), ((parseInt(a, 10) || 0) % 26 + 26) % 26)) },
  rot47: { label: "ROT47", run: T(rot47), auto: (t) => /^[!-~\s]{8,}$/.test(t) && /[^A-Za-z0-9\s]{2}/.test(t) },
  reverse: { label: "Reverse", run: (b) => toBytes([...asText(b)].reverse().join("")), auto: (t) => /^\s*=+[A-Za-z0-9+/]/.test(t) || /\/\/:s?ptth/i.test(t) || /\)\(|llehsrewop/i.test(t) || (t.length >= 16 && /^[A-Za-z0-9+/]+=*$/.test(t.trim().split("").reverse().join(""))) },
  morse: { label: "From Morse code", run: T((s) => s.trim().split(/\s*\/\s*|\s{3,}/).map((w) => w.split(/\s+/).map((c) => MORSE[c] ?? "?").join("")).join(" ")), auto: (t) => /^[.\-/\s]+$/.test(t.trim()) && /[.-]{2}/.test(t) && /\s/.test(t) },
  gunzip: { label: "Gunzip", run: (b) => stream(b, "gzip"), auto: (t, b) => b[0] === 0x1f && b[1] === 0x8b },
  zlib: { label: "Zlib inflate", run: (b) => stream(b, "deflate"), auto: (t, b) => b[0] === 0x78 && [0x01, 0x5e, 0x9c, 0xda].includes(b[1]) },
  rawInflate: { label: "Raw inflate (deflate)", run: (b) => stream(b, "deflate-raw"), auto: (t, b) => b.length > 8 && readability(b) < 0.45 && !(b[0] === 0x1f && b[1] === 0x8b) && !(b[0] === 0x78) },
  gzip: { label: "Gzip", run: (b) => stream(b, "gzip", false) },
  utf16le: { label: "Decode UTF-16LE", run: (b) => toBytes(new TextDecoder("utf-16le").decode(b)), auto: (t, b) => isUtf16le(b) },
  xorKey: { label: "XOR with key", arg: { name: "key (hex, e.g. 4b or 0a1b)", def: "41" }, run: (b, a) => { const k = hexdecode(String(a || "")); if (!k.length) throw new Error("key needed"); return b.map((x, i) => x ^ k[i % k.length]); } },
  xorBrute: { label: "XOR brute force (1 byte)", run: (b) => { const x = bestXor(b); return x.o; }, auto: (t, b) => b.length >= 8 && readability(b) < 0.7 && entropy(b) < 6.5 },
  strip: { label: "Remove whitespace", run: T((s) => s.replace(/\s+/g, "")) },
  lower: { label: "Lowercase", run: T((s) => s.toLowerCase()) },
  defang: { label: "Defang", run: T((s) => s.replace(/\./g, "[.]").replace(/^http/gim, "hxxp")) },
  refang: { label: "Refang", run: T((s) => s.replace(/\[\.\]|\(\.\)|\{\.\}/g, ".").replace(/hxxp/gi, "http").replace(/\[:\]/g, ":")) },
};
export const OP_ORDER = ["fromBase64", "toBase64", "fromHex", "toHex", "urlDecode", "urlEncode", "fromBase32", "fromBase58", "fromBase85", "htmlDecode", "unicodeUnescape", "fromCharCodes", "fromOctal", "fromBinary", "quotedPrintable", "rot13", "rotN", "rot47", "reverse", "morse", "gunzip", "zlib", "rawInflate", "gzip", "utf16le", "xorKey", "xorBrute", "strip", "lower", "defang", "refang"];

/** Runs a recipe ([{ op, arg }]) step by step. Returns the bytes and a per-step log. */
export async function runRecipe(input, steps) {
  let b = toBytes(input); const log = [];
  for (const s of steps) {
    const op = OPS[s.op]; if (!op) continue;
    try { const out = await op.run(b, s.arg); if (out.length > MAX) throw new Error("output too large"); b = out instanceof Uint8Array ? out : Uint8Array.from(out); log.push({ op: s.op, ok: true }); }
    catch (e) { log.push({ op: s.op, ok: false, error: String(e?.message || e).slice(0, 80) }); break; }
  }
  return { bytes: b, log };
}

// ---------- recognising what something is ----------
const ID_RULES = [
  [/^\$2[abxy]?\$\d\d\$[./A-Za-z0-9]{53}$/, "bcrypt password hash", "One-way: can't be decoded. Attackers crack these slowly by guessing."],
  [/^\$argon2(id|i|d)\$/, "Argon2 password hash", "One-way: can't be decoded."],
  [/^\$6\$/, "SHA-512 crypt password hash (Linux /etc/shadow)", "One-way: can't be decoded."],
  [/^\$5\$/, "SHA-256 crypt password hash", "One-way: can't be decoded."],
  [/^\$1\$/, "MD5 crypt password hash (old)", "One-way, and weak."],
  [/^\$y\$/, "yescrypt password hash (modern Linux)", "One-way: can't be decoded."],
  [/^[a-f0-9]{32}:[a-f0-9]{32}$/i, "LM:NTLM hash pair", "Windows password hashes: can be used in pass-the-hash attacks. Treat as a credential."],
  [/^eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$/, "JSON Web Token (JWT)", "A login token. The middle part decodes to its claims (see the JWT tool). Treat it as a live credential."],
  [/^U2FsdGVkX1/, "OpenSSL-encrypted data (\"Salted__\")", "Encrypted with a password (usually AES). It can't be read without the password."],
  [/^-----BEGIN ([A-Z ]+)-----/, "PEM block", "A certificate or key in text form. Private keys are secrets."],
  [/^-----BEGIN PGP MESSAGE-----/, "PGP encrypted message", "Needs the recipient's private key to read."],
  [/^ssh-(rsa|ed25519|dss) AAAA/, "SSH public key", "Public, not secret. Shows who can log in where."],
  [/^(AKIA|ASIA)[A-Z0-9]{16}$/, "AWS access key ID", "Cloud credential. If this is real and exposed, rotate it now."],
  [/^gh[pousr]_[A-Za-z0-9]{36,}$/, "GitHub token", "Code-hosting credential. If exposed, revoke it now."],
  [/^xox[baprs]-[A-Za-z0-9-]{10,}$/, "Slack token", "Chat credential. If exposed, revoke it now."],
  [/^sk-[A-Za-z0-9_-]{20,}$/, "API secret key (sk- format)", "Looks like an AI or payment provider key. If exposed, revoke it."],
  [/^AIza[0-9A-Za-z_-]{35}$/, "Google API key", "If exposed, restrict or rotate it."],
  [/^S-1-\d+(-\d+)+$/, "Windows security identifier (SID)", "Identifies a user or group. -500 is the built-in Administrator, -512 Domain Admins."],
  [/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i, "UUID / GUID", "An identifier, not an encoding."],
  [/^(bc1|[13])[a-km-zA-HJ-NP-Z1-9]{25,62}$/, "Bitcoin address", "Seen in ransom notes and sextortion emails."],
  [/^0x[a-fA-F0-9]{40}$/, "Ethereum address", "A wallet address, often in crypto scams."],
  [/^([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$/, "MAC address", "The first half identifies the hardware maker."],
];
const HASH_LEN = { 8: "CRC32", 16: "MySQL 3 or half an LM hash", 32: "MD5 or NTLM", 40: "SHA-1", 56: "SHA-224", 64: "SHA-256", 96: "SHA-384", 128: "SHA-512" };
/** What the input is, when it's something recognisable rather than (or as well as) an encoding. */
export function identify(text) {
  const t = text.trim(); const out = [];
  for (const [re, name, note] of ID_RULES) if (re.test(t)) out.push({ name, note });
  if (/^[0-9a-f]+$/i.test(t) && HASH_LEN[t.length] && !out.length) out.push({ name: `Probably a ${HASH_LEN[t.length]} hash`, note: "Hashes are one-way: they can't be decoded. Look them up in threat intel instead (Lookup tool)." });
  return out;
}
/** What decoded bytes look like when they aren't text. */
export function describeBytes(b) {
  if (b.length < 2) return null;
  const sig = [[[0x4d, 0x5a], "Windows executable (MZ header). Don't run it."], [[0x7f, 0x45, 0x4c, 0x46], "Linux executable (ELF)."], [[0x50, 0x4b, 3, 4], "ZIP archive (or Office/JAR/APK)."],
    [[0x25, 0x50, 0x44, 0x46], "PDF document."], [[0x89, 0x50, 0x4e, 0x47], "PNG image."], [[0xff, 0xd8, 0xff], "JPEG image."], [[0x1f, 0x8b], "Gzip-compressed data."], [[0x52, 0x61, 0x72, 0x21], "RAR archive."],
    [[0x37, 0x7a, 0xbc, 0xaf], "7-Zip archive."], [[0xd0, 0xcf, 0x11, 0xe0], "Old Office document (OLE). Check for macros."], [[0x4c, 0, 0, 0, 1, 0x14, 2, 0], "Windows shortcut (.lnk), a common malware lure."]];
  for (const [s, what] of sig) if (s.every((x, i) => b[i] === x)) return what;
  const e = entropy(b);
  if (readability(b) < 0.4 && e > 7.2 && b.length >= 32) return `High-entropy data (${e.toFixed(2)} bits/byte)${b.length % 16 === 0 ? ", a multiple of 16 bytes" : ""}: most likely encrypted${b.length % 16 === 0 ? " with a block cipher such as AES" : ""} or compressed. It can't be read without the key.`;
  return null;
}

// ---------- the magic search ----------
const AUTO = Object.entries(OPS).filter(([, o]) => o.auto);
/** One step of lookahead: does some sensible next step from these bytes beat the target readability? */
async function promising(b, target) {
  const text = asText(b);
  for (const [id, op] of AUTO) {
    if (["rot13", "rot47", "reverse", "xorBrute", "rawInflate"].includes(id)) continue;
    let ok = false; try { ok = op.auto(text, b); } catch { ok = false; }
    if (!ok) continue;
    try { const out = await op.run(b); if (out?.length && readability(out) >= target) return true; } catch { /* not this one */ }
  }
  return false;
}
/** Tries the likely decodings, layer by layer, and returns the best chains found (best first). */
export async function magic(input, { depth = 6, beam = 6 } = {}) {
  const start = toBytes(String(input).trim());
  const root = { bytes: start, chain: [], score: readability(start) };
  const results = [root]; const seen = new Set([latin1(start.subarray(0, 512))]);
  let frontier = [root];
  for (let d = 0; d < depth && frontier.length; d++) {
    const next = [];
    for (const node of frontier) {
      const text = asText(node.bytes);
      for (const [id, op] of AUTO) {
        if (node.chain.length && node.chain[node.chain.length - 1].op === id && (id === "rot13" || id === "reverse")) continue;   // undoes itself
        let ok = false; try { ok = op.auto(text, node.bytes); } catch { ok = false; }
        if (!ok) continue;
        let out; try { out = await op.run(node.bytes); } catch { continue; }
        if (!out || !out.length || out.length > MAX || same(out, node.bytes)) continue;
        const key = latin1(out.subarray(0, 512)); if (seen.has(key)) continue; seen.add(key);
        const step = { op: id };
        if (id === "xorBrute") { const x = bestXor(node.bytes); step.arg = x.k.toString(16).padStart(2, "0"); step.op = "xorKey"; }
        const score = readability(out) + (describeBytes(out) && !/High-entropy/.test(describeBytes(out)) ? 0.35 : 0);
        // ROT, XOR and reverse can only win by making things clearly more readable, and any step that makes
        // things less readable (base64 to UTF-16 or compressed bytes, say) must lead somewhere one step later.
        const weak = ["rot13", "rot47", "reverse", "xorBrute"].includes(id);
        if ((weak && score < node.score + 0.18) || score < node.score - 0.25) { if (!(await promising(out, node.score + 0.18))) continue; }
        const n = { bytes: out, chain: [...node.chain, step], score };
        next.push(n); results.push(n);
      }
    }
    frontier = next.sort((a, b) => b.score - a.score).slice(0, beam);
  }
  // Rank: most readable first; among equally readable, the one that peeled more layers.
  return results.filter((r) => r.chain.length).sort((a, b) => (b.score - a.score) || (b.chain.length - a.chain.length)).slice(0, 5)
    .map((r) => ({ ...r, text: asText(r.bytes), what: describeBytes(r.bytes) }));
}
export const stepLabel = (s) => (OPS[s.op]?.label || s.op) + (s.arg !== undefined && s.arg !== "" ? ` (${s.op === "xorKey" ? "key 0x" : ""}${s.arg})` : "");
