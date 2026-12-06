// Static sandbox for the Toolbox. Takes a file apart and reports what it would try to do, without ever
// opening or running it: nothing is executed, rendered, fetched or uploaded. Everything here works on bytes.
// Covers PDF (JavaScript, auto-actions, embedded files, compressed and hidden objects), Windows executables,
// Office files (macros, Excel 4.0 sheets, remote templates, DDE), RTF, shortcuts (.lnk), OneNote, ZIP and scripts.
// Plain JavaScript with no DOM use, so it is unit-tested in backend/tests/sandbox.test.mjs.
import { MARKERS, entropy, strings } from "./filetriage.js";

export const LIMITS = { file: 50 * 1024 * 1024, inflate: 8 * 1024 * 1024, inflateTotal: 64 * 1024 * 1024, streams: 600, objects: 30000, snippet: 20000, zipEntries: 4000 };
export const SEV = { high: 3, med: 2, low: 1, info: 0 };

// ---------- byte helpers ----------
const L1 = new TextDecoder("latin1");
const latin1 = (b, s = 0, e = b.length) => L1.decode(b.subarray(Math.max(0, s), Math.min(b.length, e)));
const u8 = (b, o) => (o >= 0 && o < b.length ? b[o] : 0);
const u16 = (b, o) => (o >= 0 && o + 1 < b.length ? b[o] | (b[o + 1] << 8) : 0);
const u32 = (b, o) => (o >= 0 && o + 3 < b.length ? (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0 : 0);
const starts = (b, sig, at = 0) => sig.every((v, i) => b[at + i] === v);
const concat = (parts) => { let n = 0; for (const p of parts) n += p.length; const o = new Uint8Array(n); let i = 0; for (const p of parts) { o.set(p, i); i += p.length; } return o; };
const utf16le = (b, s, e) => { let o = ""; for (let i = s; i + 1 < Math.min(e, b.length); i += 2) { const c = b[i] | (b[i + 1] << 8); if (!c) break; o += String.fromCharCode(c); } return o; };
const cstr = (b, o, max = 520) => { let s = ""; for (let i = o; i < b.length && i < o + max && b[i]; i++) s += String.fromCharCode(b[i]); return s; };
const clip = (s, n = 160) => { s = String(s).replace(/\s+/g, " ").trim(); return s.length > n ? s.slice(0, n - 1) + "…" : s; };
const ext = (name) => ((String(name).match(/\.([a-z0-9]{1,8})$/i) || [])[1] || "").toLowerCase();

/** Inflate with a hard output cap, so a decompression bomb can't fill memory. Returns what it got before an error. */
export async function inflate(bytes, format = "deflate", cap = LIMITS.inflate) {
  if (typeof DecompressionStream === "undefined") throw new Error("This browser can't decompress");
  const ds = new DecompressionStream(format);
  const w = ds.writable.getWriter(); w.write(bytes).catch(() => {}); w.close().catch(() => {});
  const r = ds.readable.getReader(); const parts = []; let n = 0;
  try {
    for (;;) {
      const { done, value } = await r.read(); if (done) break;
      n += value.length;
      if (n > cap) { parts.push(value.subarray(0, value.length - (n - cap))); r.cancel().catch(() => {}); return { bytes: concat(parts), capped: true }; }
      parts.push(value);
    }
  } catch (e) { if (!n) throw e; return { bytes: concat(parts), partial: true }; }
  return { bytes: concat(parts) };
}

// ---------- report ----------
function report(kind, label) {
  const r = { kind, label, findings: [], facts: [], code: [], urls: new Set(), entries: [], notes: [], budget: LIMITS.inflateTotal };
  r.add = (sev, t, d = "", o = {}) => { if (!r.findings.some((f) => f.t === t)) r.findings.push({ sev, t, d, ...o }); };
  r.fact = (k, v) => { if (v !== "" && v != null) r.facts.push([k, String(v)]); };
  r.snip = (title, text, lang = "") => { if (r.code.length < 40 && text && !r.code.some((c) => c.text === text)) r.code.push({ title, lang, text: text.length > LIMITS.snippet ? text.slice(0, LIMITS.snippet) + "\n… (cut here)" : text, size: text.length }); };
  r.url = (u) => { u = String(u).trim(); if (/^(https?|ftp|file|smb|mhtml|ms-[a-z-]+|search-ms|\\\\)[:\\]/i.test(u) && r.urls.size < 300) r.urls.add(u.slice(0, 500)); };
  return r;
}
const finish = (r) => {
  r.findings.sort((a, b) => SEV[b.sev] - SEV[a.sev]);
  const top = r.findings.length ? SEV[r.findings[0].sev] : 0;
  r.verdict = top >= 3 ? "danger" : top === 2 ? "suspicious" : "quiet";
  r.urls = [...r.urls];
  delete r.add; delete r.fact; delete r.snip; delete r.url; delete r.budget;
  return r;
};

// ---------- what is it? ----------
const ONE_GUID = [0xe4, 0x52, 0x5c, 0x7b, 0x8c, 0xd8, 0xa7, 0x4d, 0xae, 0xb1, 0x53, 0x78, 0xd0, 0x29, 0x96, 0xd3];
const LNK_HEAD = [0x4c, 0, 0, 0, 0x01, 0x14, 0x02, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46];
export function sniff(b, name = "") {
  const head = latin1(b, 0, 1024);
  if (head.includes("%PDF-")) return "pdf";
  if (starts(b, [0x4d, 0x5a])) return "pe";
  if (starts(b, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])) return "ole";
  if (starts(b, [0x50, 0x4b, 0x03, 0x04]) || starts(b, [0x50, 0x4b, 0x05, 0x06])) return "zip";
  if (head.startsWith("{\\rt")) return "rtf";
  if (starts(b, LNK_HEAD)) return "lnk";
  if (starts(b, ONE_GUID)) return "one";
  if (latin1(b, 0x8001, 0x8006) === "CD001") return "iso";
  if (starts(b, [0x7f, 0x45, 0x4c, 0x46])) return "elf";
  const sample = b.subarray(0, 8192); let bin = 0; for (const c of sample) if (c < 9 || (c > 13 && c < 32)) bin++;
  const utf16 = (b[0] === 0xff && b[1] === 0xfe) || (b.length > 8 && b[1] === 0 && b[3] === 0 && b[0] > 31);
  if (utf16 || bin / Math.max(1, sample.length) < 0.02) return "text";
  return "bin";
}
const LABEL = { pdf: "PDF document", pe: "Windows program", ole: "Older Office file (OLE)", zip: "ZIP archive", ooxml: "Office document", rtf: "Rich Text (RTF)", lnk: "Windows shortcut (.lnk)", one: "OneNote notebook", iso: "Disk image (ISO)", elf: "Linux program", text: "Text or script", bin: "Unknown binary" };

/** Analyse a file. `b` is a Uint8Array of the whole file. Never runs anything in it. */
export async function analyse(b, name = "") {
  let kind = sniff(b, name);
  const r = report(kind, LABEL[kind]);
  if (b.length > LIMITS.file) { r.add("info", "Only the first 50 MB was read", "Very large files are cut short to keep your browser responsive."); b = b.subarray(0, LIMITS.file); }
  const e = ext(name);
  try {
    if (kind === "pdf") await pdf(b, r);
    else if (kind === "pe") pe(b, r);
    else if (kind === "ole") await ole(b, r, name);
    else if (kind === "zip") { kind = await zip(b, r, name); r.kind = kind; }
    else if (kind === "rtf") rtf(b, r);
    else if (kind === "lnk") lnk(b, r);
    else if (kind === "one") one(b, r);
    else if (kind === "iso") r.add("med", "Disk image", "ISO and IMG files are used to slip programs past Mark-of-the-Web, so Windows doesn't warn when they run.", { id: "T1553.005" });
    else if (kind === "text") script(b, r, name);
    else stringScan(b, r, "", true);
  } catch (err) { r.notes.push(`Part of the file couldn't be read (${clip(err?.message || err, 80)}). It may be damaged, or built to confuse tools like this one.`); }
  // Disguise checks apply to everything.
  if (/\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|rtf)\.(exe|scr|com|pif|js|jse|vbs|vbe|wsf|lnk|hta|bat|cmd|ps1|msi|iso|img)$/i.test(name)) r.add("high", "Double file extension", `"${clip(name, 60)}" is really a .${e}. Windows hides known extensions, so it looks like a document.`, { id: "T1036.007" });
  if (/[\u202e\u202d]/.test(name)) r.add("high", "Right-to-left override in the name", "A hidden character reverses part of the file name to disguise its real extension.", { id: "T1036.002" });
  const want = { pe: ["exe", "dll", "scr", "sys", "cpl", "ocx", "com", "efi", "mui", "drv"], pdf: ["pdf"], lnk: ["lnk"], one: ["one"], rtf: ["rtf", "doc"], ooxml: ["docx", "docm", "xlsx", "xlsm", "pptx", "pptm", "dotm", "xlam", "ppsm", "dotx", "xltx", "xltm", "potm", "vsdx", "vsdm"], ole: ["doc", "xls", "ppt", "msi", "msg", "dot", "xlt", "pps", "pub", "vsd", "xla"] }[kind];
  if (want && e && !want.includes(e)) r.add(kind === "pe" ? "high" : "med", "The name doesn't match the content", `Named .${e}, but inside it's a ${LABEL[kind].toLowerCase()}.`, { id: "T1036.008" });
  r.fact("Detected as", r.label);
  return finish(r);
}

// ---------- shared string rules (programs, macros, scripts) ----------
const RULES = [
  [/\b(?:vssadmin(?:\.exe)?\s+delete\s+shadows|wmic(?:\.exe)?\s+shadowcopy\s+delete|wbadmin\s+delete\s+catalog|bcdedit(?:\.exe)?\s+\/set\s+\S+\s+recoveryenabled\s+no)/i, "high", "Deletes backups or shadow copies", "What ransomware does just before encrypting.", "T1490"],
  [/\bmimikatz\b|sekurlsa::|lsadump::/i, "high", "Credential-dumping tool names", "Strings from Mimikatz or similar.", "T1003"],
  [/AmsiScanBuffer|amsiInitFailed|AmsiUtils/i, "high", "Tries to switch off AMSI", "AMSI lets antivirus see scripts as they run. Turning it off blinds it.", "T1562.001"],
  [/Add-MpPreference\s+-Exclusion|Set-MpPreference\s+-Disable|DisableRealtimeMonitoring/i, "high", "Weakens Microsoft Defender", "Adds exclusions or turns off real-time protection.", "T1562.001"],
  [/api\.telegram\.org\/bot|discord(?:app)?\.com\/api\/webhooks/i, "high", "Sends data to a Telegram bot or Discord webhook", "A favourite way to steal passwords and files without running a server.", "T1567"],
  [/\bwevtutil(?:\.exe)?\s+cl\b|Clear-EventLog/i, "med", "Clears event logs", "Covering tracks.", "T1070.001"],
  [/schtasks(?:\.exe)?\s+\/create|New-ScheduledTask|Register-ScheduledTask/i, "med", "Creates a scheduled task", "A common way to survive a reboot.", "T1053.005"],
  [/\\(?:Software\\)?Microsoft\\Windows\\CurrentVersion\\Run(?:Once)?\b/i, "med", "Touches a Run key", "Programs listed there start at every sign-in.", "T1547.001"],
  [/certutil(?:\.exe)?\s+[^\n]{0,40}(?:-urlcache|-decode|-decodehex)/i, "high", "Uses certutil to download or decode", "A built-in Windows tool misused as a downloader.", "T1105"],
  [/bitsadmin(?:\.exe)?\s+[^\n]{0,40}\/transfer/i, "med", "Uses bitsadmin to download", "A built-in Windows tool misused as a downloader.", "T1197"],
  [/regsvr32(?:\.exe)?\s+[^\n]{0,60}\/i:\s*https?:/i, "high", "regsvr32 loading a script from the web", "The 'Squiblydoo' trick.", "T1218.010"],
  [/\bmshta(?:\.exe)?\s+["']?(?:https?:|vbscript:|javascript:)/i, "high", "mshta running remote or inline script", "", "T1218.005"],
  [/rundll32(?:\.exe)?\s+[^\n]{0,80}(?:javascript:|url\.dll|shell32\.dll,\s*Control_RunDLL|\\\\)/i, "high", "rundll32 used to run something unusual", "", "T1218.011"],
  [/powershell(?:\.exe)?[^\n]{0,80}\s-(?:e|ec|en|enc|enco|encodedcommand)\s+[A-Za-z0-9+/=]{20,}/i, "high", "Runs encoded PowerShell", "The command is hidden in Base64.", "T1059.001"],
  [/powershell(?:\.exe)?[^\n]{0,120}-(?:w|win|windowstyle)\s+h(?:idden)?\b/i, "med", "Hidden PowerShell window", "", "T1564.003"],
  [/powershell(?:\.exe)?[^\n]{0,120}-(?:ep|exec|executionpolicy)\s+bypass/i, "med", "PowerShell execution policy bypassed", "", "T1059.001"],
  [/\bIEX\b|Invoke-Expression/i, "med", "Runs text as code (Invoke-Expression)", "", "T1059.001"],
  [/DownloadString|DownloadFile|DownloadData|Net\.WebClient|Invoke-WebRequest|Invoke-RestMethod|Start-BitsTransfer/i, "med", "Downloads from the internet", "", "T1105"],
  [/FromBase64String/i, "low", "Decodes Base64 at run time", "", "T1140"],
  [/\.onion\b/i, "med", "Tor .onion address", "", "T1090.003"],
  [/your (?:files|documents|network)[^\n]{0,30}(?:have been|are|were) encrypted|decrypt(?:or|ion) (?:key|tool)|\bransom\b/i, "high", "Ransom note wording", "", "T1486"],
];
function ruleScan(text, r, where = "") {
  for (const [rx, sev, t, d, id] of RULES) { const m = rx.exec(text); if (m) r.add(sev, t, d, { id, ev: clip(lineAt(text, m.index), 180), where }); }
  for (const m of text.matchAll(/\b(?:https?|ftp):\/\/[^\s"'<>\\)\]}]{4,300}/gi)) { r.url(m[0]); if (r.urls.size >= 300) break; }
}
const lineAt = (text, i) => { const s = text.lastIndexOf("\n", i) + 1; const e = text.indexOf("\n", i); return text.slice(s, e < 0 ? Math.min(text.length, s + 400) : Math.min(e, s + 400)); };

// ---------- PDF ----------
const PDF_KEYS = ["/JS", "/JavaScript", "/OpenAction", "/AA", "/Launch", "/EmbeddedFile", "/URI", "/SubmitForm", "/GoToR", "/GoToE", "/ImportData", "/RichMedia", "/XFA", "/AcroForm", "/ObjStm", "/Encrypt", "/JBIG2Decode"];
const unhexName = (s) => s.replace(/\/[^\s/[\]<>()%{}]+/g, (n) => (n.includes("#") ? n.replace(/#([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16))) : n));
function pdfString(s, i) {
  // Literal string starting at s[i] === "(" — balanced parentheses with backslash escapes. Returns [text, end].
  let depth = 0, out = "";
  const ESC = { n: "\n", r: "\r", t: "\t", b: "\b", f: "\f", "(": "(", ")": ")", "\\": "\\" };
  for (let j = i; j < s.length && j < i + 2e6; j++) {
    const c = s[j];
    if (c === "\\") { const n = s[j + 1]; if (n in ESC) { out += ESC[n]; j++; } else if (/[0-7]/.test(n)) { const m = s.slice(j + 1, j + 4).match(/^[0-7]{1,3}/)[0]; out += String.fromCharCode(parseInt(m, 8) & 255); j += m.length; } else if (n === "\r" || n === "\n") { j += n === "\r" && s[j + 2] === "\n" ? 2 : 1; } else { j++; } continue; }
    if (c === "(") { if (depth++) out += c; continue; }
    if (c === ")") { if (--depth === 0) return [decodeText(out), j + 1]; out += c; continue; }
    out += c;
  }
  return [decodeText(out), s.length];
}
const pdfHex = (s, i) => { const e = s.indexOf(">", i); const h = s.slice(i + 1, e < 0 ? i + 2e6 : e).replace(/[^0-9a-f]/gi, ""); let o = ""; for (let k = 0; k < h.length; k += 2) o += String.fromCharCode(parseInt((h[k] + (h[k + 1] || "0")), 16)); return [decodeText(o), e + 1]; };
const decodeText = (s) => { if (s.charCodeAt(0) === 0xfe && s.charCodeAt(1) === 0xff) { let o = ""; for (let i = 2; i + 1 < s.length; i += 2) o += String.fromCharCode((s.charCodeAt(i) << 8) | s.charCodeAt(i + 1)); return o; } return s; };
function a85(s) {
  const out = []; let t = [], z = s.replace(/\s/g, ""); if (z.startsWith("<~")) z = z.slice(2); const e = z.indexOf("~>"); if (e >= 0) z = z.slice(0, e);
  for (const ch of z) { if (ch === "z" && !t.length) { out.push(0, 0, 0, 0); continue; } const c = ch.charCodeAt(0) - 33; if (c < 0 || c > 84) continue; t.push(c);
    if (t.length === 5) { let v = 0; for (const d of t) v = v * 85 + d; out.push((v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255); t = []; } }
  if (t.length) { const n = t.length; while (t.length < 5) t.push(84); let v = 0; for (const d of t) v = v * 85 + d; for (let k = 0; k < n - 1; k++) out.push((v >>> (24 - 8 * k)) & 255); }
  return Uint8Array.from(out);
}
async function pdfDecode(raw, dict, r) {
  const fm = dict.match(/\/Filter\s*(\[[^\]]*\]|\/[A-Za-z0-9]+)/); if (!fm) return { bytes: raw };
  const filters = fm[1].match(/\/[A-Za-z0-9]+/g) || []; let b = raw;
  for (const f of filters) {
    if (r.budget <= 0) return null;
    if (f === "/FlateDecode" || f === "/Fl") {
      let o; try { o = await inflate(b, "deflate", Math.min(LIMITS.inflate, r.budget)); } catch { try { o = await inflate(b.subarray(2), "deflate-raw", Math.min(LIMITS.inflate, r.budget)); } catch { return null; } }
      r.budget -= o.bytes.length; if (o.capped) r.capped = true; b = o.bytes;
    } else if (f === "/ASCIIHexDecode" || f === "/AHx") { const h = latin1(b).replace(/>.*$/s, "").replace(/[^0-9a-f]/gi, ""); const o = new Uint8Array(h.length >> 1); for (let i = 0; i < o.length; i++) o[i] = parseInt(h.substr(i * 2, 2), 16); b = o; }
    else if (f === "/ASCII85Decode" || f === "/A85") b = a85(latin1(b));
    else return { bytes: b, unsupported: f };   // images and LZW: not where scripts live
  }
  return { bytes: b };
}
async function pdf(b, r) {
  const s = latin1(b);
  const hdr = s.indexOf("%PDF-");
  r.fact("PDF version", (s.slice(hdr + 5, hdr + 8).match(/^\d\.\d/) || [""])[0]);
  if (hdr > 0) r.add("med", "Data before the PDF header", `${hdr} bytes come before %PDF. Files that are two formats at once (polyglots) use this to fool scanners.`, { id: "T1027.009" });
  const eofs = [...s.matchAll(/%%EOF/g)].length; if (eofs > 1) r.fact("Saved versions", `${eofs} (edited after creation)`);
  const lastEof = s.lastIndexOf("%%EOF"); if (lastEof > 0 && b.length - lastEof > 2048) r.add("low", "Data after the end of the PDF", `${(b.length - lastEof - 5).toLocaleString()} bytes sit after the final %%EOF, where PDF readers don't look.`, { id: "T1027" });
  // Objects, including ones packed inside compressed object streams.
  const objs = new Map(); const marks = [];
  for (const m of s.matchAll(/(\d{1,7})\s+(\d{1,5})\s+obj\b/g)) { marks.push([+m[1], m.index, m.index + m[0].length]); if (marks.length >= LIMITS.objects) break; }
  let streams = 0, decoded = 0, hexNames = false; const texts = [];
  for (let i = 0; i < marks.length; i++) {
    const [num, , from] = marks[i]; const to = i + 1 < marks.length ? marks[i + 1][1] : s.length;
    let body = s.slice(from, to); const endo = body.indexOf("endobj"); if (endo >= 0) body = body.slice(0, endo);
    const sm = body.match(/\bstream\r?\n/); let dict = sm ? body.slice(0, sm.index) : body;
    if (/#[0-9a-f]{2}/i.test(dict)) { const u = unhexName(dict); if (u !== dict) { hexNames = hexNames || PDF_KEYS.some((k) => u.includes(k) && !dict.includes(k)); dict = u; } }
    const o = { num, dict, text: "" };
    if (sm) {
      streams++;
      const ds = from + sm.index + sm[0].length; let de = s.indexOf("endstream", ds); if (de < 0 || de > to) de = to;
      if (!/\/Subtype\s*\/Image|\/Type\s*\/XObject/.test(dict) && decoded < LIMITS.streams && r.budget > 0) {
        const out = await pdfDecode(b.subarray(ds, de), dict, r);
        if (out && !out.unsupported) { decoded++; o.text = latin1(out.bytes); }
      }
      if (/\/Type\s*\/ObjStm/.test(dict) && o.text) {
        const first = +(dict.match(/\/First\s+(\d+)/) || [])[1] || 0; const n = +(dict.match(/\/N\s+(\d+)/) || [])[1] || 0;
        const nums = o.text.slice(0, first).trim().split(/\s+/).map(Number);
        for (let k = 0; k < Math.min(n, nums.length / 2, 5000); k++) {
          const st = first + nums[2 * k + 1], en = k + 1 < n ? first + nums[2 * k + 3] : o.text.length;
          if (Number.isFinite(st) && Number.isFinite(en) && st < en) { let d2 = o.text.slice(st, en); if (/#[0-9a-f]{2}/i.test(d2)) { const u = unhexName(d2); hexNames = hexNames || PDF_KEYS.some((kk) => u.includes(kk) && !d2.includes(kk)); d2 = u; } objs.set(nums[2 * k], { num: nums[2 * k], dict: d2, text: "", packed: true }); }
        }
      }
    }
    objs.set(num, o); texts.push(dict);
  }
  for (const o of objs.values()) if (o.packed) texts.push(o.dict);
  const all = texts.join("\n");
  r.fact("Objects", objs.size.toLocaleString()); r.fact("Streams", `${streams.toLocaleString()}${decoded ? ` (${decoded} decompressed)` : ""}`);
  r.fact("Pages", ([...all.matchAll(/\/Type\s*\/Page\b/g)].length || "").toString());
  const count = (k) => [...all.matchAll(new RegExp(k.replace("/", "\\/") + "(?![A-Za-z])", "g"))].length;
  const kc = Object.fromEntries(PDF_KEYS.map((k) => [k, count(k)]));
  r.keywords = PDF_KEYS.map((k) => [k, kc[k]]);
  if (hexNames) r.add("high", "Hidden keywords", "Names like /JavaScript are spelled with #-hex escapes (for example /J#61vaScript), a trick to slip past simple scanners.", { id: "T1027" });
  if (kc["/Encrypt"]) r.add("info", "Encrypted PDF", "Strings and streams are encrypted, so scripts inside may not be visible here. Treat the result as partial.");
  // JavaScript: /JS (string), /JS <hex>, /JS n 0 R (to a string or a stream).
  const js = [];
  const grabJS = (o) => {
    const d = o.dict; let i = -1;
    while ((i = d.indexOf("/JS", i + 1)) >= 0) {
      if (/[A-Za-z]/.test(d[i + 3] || "")) continue;
      let j = i + 3; while (/\s/.test(d[j] || "")) j++;
      if (d[j] === "(") js.push([o.num, pdfString(d, j)[0]]);
      else if (d[j] === "<" && d[j + 1] !== "<") js.push([o.num, pdfHex(d, j)[0]]);
      else { const ref = d.slice(j, j + 24).match(/^(\d+)\s+\d+\s+R/); const t = ref && objs.get(+ref[1]);
        if (t) { if (t.text) js.push([t.num, decodeText(t.text)]); else { const k = t.dict.search(/[(<]/); if (k >= 0) js.push([t.num, t.dict[k] === "(" ? pdfString(t.dict, k)[0] : pdfHex(t.dict, k)[0]]); } } }
    }
  };
  for (const o of objs.values()) grabJS(o);
  // XFA forms carry their own <script> blocks.
  for (const o of objs.values()) if (o.text && /<(?:xdp:xdp|template)\b/.test(o.text)) for (const m of o.text.matchAll(/<script\b[^>]*>([\s\S]{1,200000}?)<\/script>/gi)) js.push([o.num, m[1]]);
  const seen = new Set();
  for (const [n, code] of js) {
    const c = code.trim(); if (!c || seen.has(c)) continue; seen.add(c);
    r.snip(`JavaScript in object ${n}`, c, "js"); jsHeuristics(c, r, `object ${n}`);
  }
  const auto = kc["/OpenAction"] || kc["/AA"];
  if (seen.size) r.add(auto ? "high" : "med", auto ? "JavaScript that runs when the PDF opens" : "Contains JavaScript", `${seen.size} script${seen.size > 1 ? "s" : ""} found${auto ? ", wired to an automatic action (/OpenAction or /AA)" : ""}. Shown below as text. Normal invoices and reports almost never need scripts.`, { id: "T1059.007" });
  else if (kc["/JS"] || kc["/JavaScript"]) r.add("med", "Mentions JavaScript", "The /JavaScript keyword is present, but the script itself couldn't be pulled out (it may be encrypted or damaged).", { id: "T1059.007" });
  if (kc["/Launch"]) { const m = all.match(/\/Launch[\s\S]{0,400}?\/F\s*\(([^)]{1,300})\)/); const p = all.match(/\/P\s*\(([^)]{1,300})\)/);
    r.add("high", "Launch action: can start a program", m ? `Target: ${clip(m[1], 120)}${p ? ` with ${clip(p[1], 120)}` : ""}` : "Asks the reader to run a program or open a file.", { id: "T1204.002" }); }
  if (kc["/EmbeddedFile"]) { const names = [...all.matchAll(/\/(?:UF|F)\s*\(([^)]{1,200})\)/g)].map((m) => decodeText(m[1])).filter((x, i, a) => a.indexOf(x) === i).slice(0, 8);
    r.add(/exportDataObject/.test([...seen].join("\n")) ? "high" : "med", "Carries embedded files", names.length ? `Attached: ${names.map((x) => clip(x, 60)).join(", ")}` : "Files are attached inside the PDF.", { id: "T1027.006" });
    for (const n of names) if (/\.(exe|scr|js|vbs|hta|lnk|bat|cmd|ps1|dll|iso|img|docm|xlsm|zip|rar|7z)$/i.test(n)) r.add("high", "Embedded file that can run code", `${clip(n, 60)} is attached.`, { id: "T1204.002" }); }
  if (kc["/SubmitForm"]) r.add("med", "Submits form data to a server", "Could send whatever is typed into the form, such as a password, to someone else's server.", { id: "T1056.003" });
  if (kc["/GoToR"] || kc["/GoToE"]) r.add("low", "Jumps to another document", "Remote or embedded go-to actions can open a second file.");
  if (kc["/ImportData"]) r.add("med", "Imports data from a file", "Old abuse path for reading local files.");
  if (kc["/RichMedia"]) r.add("med", "Rich media (Flash or 3D)", "Historically a big exploit target.");
  if (kc["/XFA"]) r.add("low", "XFA form", "Dynamic forms with their own scripting engine.");
  if (kc["/JBIG2Decode"]) r.add("low", "JBIG2 images", "A decoder with a long history of exploits.");
  if (auto && !seen.size && !kc["/Launch"]) r.add("low", "Automatic action on open", "Something is set to happen when the file opens (often just 'go to page 1').");
  for (const m of all.matchAll(/\/URI\s*\(([^)]{1,600})\)/g)) r.url(decodeText(m[1]));
  for (const m of all.matchAll(/\/URI\s*<([0-9a-f\s]{2,1200})>/gi)) r.url(pdfHex(m[0], m[0].indexOf("<"))[0]);
  if (r.urls.size) r.add("info", `${r.urls.size} web link${r.urls.size > 1 ? "s" : ""}`, "Listed below, defanged. A PDF that only says 'click here to view the document' is a classic phishing lure.", { id: "T1566.001" });
  if (r.capped) r.notes.push("Some streams decompress to more than 8 MB and were cut short, a common trick against scanners.");
}
const JS_RULES = [
  [/\beval\s*\(/, "med", "Builds and runs code on the fly (eval)", "T1027"],
  [/\bunescape\s*\(|String\.fromCharCode|\\x[0-9a-f]{2}(?:\\x[0-9a-f]{2}){20,}/i, "med", "Decodes hidden text at run time", "T1140"],
  [/(?:%u[0-9a-f]{4}){16,}|(?:\\u[0-9a-f]{4}){30,}/i, "high", "Shellcode-style escapes", "T1203"],
  [/(?:%u0c0c|%u0a0a|%u9090|0c0c0c0c){4,}/i, "high", "Heap-spray pattern", "T1203"],
  [/util\.printf/, "high", "util.printf (old Adobe Reader exploit, CVE-2008-2992)", "T1203"],
  [/Collab\.(?:collectEmailInfo|getIcon)/, "high", "Collab exploit call (CVE-2007-5659 or CVE-2009-0927)", "T1203"],
  [/media\.newPlayer|spell\.customDictionaryOpen|\.getAnnots\s*\(/, "high", "Known Reader exploit call", "T1203"],
  [/exportDataObject/, "high", "Saves an embedded file to disk, and can open it", "T1204.002"],
  [/app\.launchURL|\.getURL\s*\(|app\.openDoc|this\.submitForm/, "med", "Opens a web address or sends data", "T1566.002"],
  [/app\.setTimeOut|app\.setInterval/, "low", "Runs code on a timer", ""],
  [/new\s+ActiveXObject|WScript\.Shell|Scripting\.FileSystemObject/i, "high", "Windows scripting objects", "T1059.007"],
];
function jsHeuristics(code, r, where) {
  for (const [rx, sev, t, id] of JS_RULES) { const m = rx.exec(code); if (m) r.add(sev, t, "", { id, ev: clip(lineAt(code, m.index), 180), where }); }
  if (code.split("\n").some((l) => l.length > 4000)) r.add("low", "Very long single line of script", "Typical of packed or obfuscated code.", { id: "T1027", where });
  ruleScan(code, r, where);
}

// ---------- Windows programs (PE) ----------
const API = [
  [/^(VirtualAllocEx|WriteProcessMemory|CreateRemoteThread(Ex)?|NtUnmapViewOfSection|ZwUnmapViewOfSection|QueueUserAPC|NtQueueApcThread|SetThreadContext|NtCreateThreadEx|RtlCreateUserThread)$/, "high", "Can inject code into other programs", "T1055"],
  [/^(SetWindowsHookEx[AW]|GetAsyncKeyState|GetKeyboardState|RegisterRawInputDevices)$/, "med", "Can watch the keyboard", "T1056.001"],
  [/^(URLDownloadToFile[AW]|InternetOpenUrl[AW]|InternetReadFile|WinHttpOpen|WinHttpSendRequest|HttpSendRequest[AW]|InternetConnect[AW])$/, "med", "Talks to the internet", "T1071.001"],
  [/^(IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess|OutputDebugString[AW])$/, "low", "Checks for debuggers", "T1622"],
  [/^(CryptEncrypt|CryptGenKey|BCryptEncrypt|CryptImportKey)$/, "low", "Encrypts data", "T1486"],
  [/^(RegSetValueEx[AW]|RegCreateKeyEx[AW]|CreateService[AW]|ChangeServiceConfig[AW])$/, "low", "Changes the registry or services", "T1547"],
  [/^(AdjustTokenPrivileges|LookupPrivilegeValue[AW]|ImpersonateLoggedOnUser|DuplicateTokenEx)$/, "low", "Plays with access tokens", "T1134"],
  [/^(GetClipboardData|SetClipboardData)$/, "low", "Reads or writes the clipboard", "T1115"],
  [/^(BitBlt|GetDC)$/, "info", "Can capture the screen", "T1113"],
  [/^(WinExec|ShellExecute(Ex)?[AW]?|CreateProcess[AW]|CreateProcessAsUser[AW])$/, "info", "Starts other programs", "T1106"],
];
const PACKERS = [[/^UPX[0-9!]?$/i, "UPX"], [/^\.aspack$|^\.adata$/i, "ASPack"], [/^\.themida$|^\.winlice$/i, "Themida"], [/^\.vmp[0-9]$/i, "VMProtect"], [/^\.MPRESS[12]$/i, "MPRESS"], [/^\.petite$/i, "Petite"], [/^\.nsp[012]$/i, "NsPack"], [/^\.enigma[12]?$/i, "Enigma"]];
const MACHINE = { 0x14c: "x86 (32-bit)", 0x8664: "x64 (64-bit)", 0xaa64: "ARM64", 0x1c4: "ARM", 0x200: "Itanium" };
function pe(b, r) {
  const lf = u32(b, 0x3c);
  if (!lf || lf > b.length - 24 || !starts(b, [0x50, 0x45, 0, 0], lf)) { r.add("low", "DOS header only", "Starts like a program but the Windows header is missing or broken."); return; }
  const coff = lf + 4, nsec = Math.min(u16(b, coff + 2), 96), ts = u32(b, coff + 4), optSize = u16(b, coff + 16), ch = u16(b, coff + 18), opt = coff + 20;
  const magic = u16(b, opt), p64 = magic === 0x20b, ep = u32(b, opt + 16), sub = u16(b, opt + 68), dllc = u16(b, opt + 70);
  const dirs = opt + (p64 ? 112 : 96), nDirs = Math.min(u32(b, opt + (p64 ? 108 : 92)), 16);
  const dir = (i) => (i < nDirs ? [u32(b, dirs + i * 8), u32(b, dirs + i * 8 + 4)] : [0, 0]);
  const dll = !!(ch & 0x2000); r.label = dll ? "Windows library (DLL)" : "Windows program";
  r.fact("Machine", MACHINE[u16(b, coff)] || `0x${u16(b, coff).toString(16)}`);
  r.fact("Type", `${dll ? "DLL" : "Program"}${sub === 2 ? ", windowed" : sub === 3 ? ", console" : sub === 1 ? ", driver" : ""}${dir(14)[0] ? ", .NET" : ""}`);
  const when = new Date(ts * 1000);
  r.fact("Built (as claimed)", ts ? when.toISOString().replace("T", " ").slice(0, 16) + " UTC" : "blank");
  if (ts && (ts * 1000 > Date.now() + 864e5 || when.getUTCFullYear() < 1995) && !dir(14)[0]) r.add("low", "Build date looks fake", "It's in the future or before 1995. Often wiped or forged. (Some normal compilers write a hash here instead.)", { id: "T1070.006" });
  const secs = [];
  for (let i = 0; i < nsec; i++) {
    const o = opt + optSize + i * 40; if (o + 40 > b.length) break;
    const name = latin1(b, o, o + 8).replace(/\0.*$/s, ""), vs = u32(b, o + 8), va = u32(b, o + 12), rs = u32(b, o + 16), rp = u32(b, o + 20), c = u32(b, o + 36);
    const raw = b.subarray(Math.min(rp, b.length), Math.min(rp + rs, b.length));
    secs.push({ name, vs, va, rs, rp, c, ent: raw.length ? entropy(raw) : 0, x: !!(c & 0x20000000), w: !!(c & 0x80000000) });
  }
  r.sections = secs.map((s) => ({ name: s.name || "(blank)", size: s.rs, ent: +s.ent.toFixed(2), flags: `${c3(s.c)}` }));
  const off = (rva) => { for (const s of secs) if (rva >= s.va && rva < s.va + Math.max(s.vs, s.rs)) return s.rp + (rva - s.va); return -1; };
  const epSec = secs.find((s) => ep >= s.va && ep < s.va + Math.max(s.vs, s.rs));
  for (const s of secs) {
    for (const [rx, n] of PACKERS) if (rx.test(s.name)) r.add("med", `Packed with ${n}`, "The real code is compressed or encrypted and unpacks itself in memory, which hides it from scanners.", { id: "T1027.002" });
    if (s.x && s.w) r.add("med", "A section is both writable and runnable", `"${s.name}" can be changed and then run, typical of self-unpacking code.`, { id: "T1027.002" });
    if (s.rs > 1024 && s.ent > 7.2 && s.x) r.add("med", "Packed or encrypted code", `Section "${s.name}" has entropy ${s.ent.toFixed(2)} of 8.`, { id: "T1027.002" });
  }
  if (ep && !epSec) r.add("med", "Starts outside any section", "The entry point doesn't fall inside the program's own code.", { id: "T1027" });
  else if (epSec && !epSec.x) r.add("med", "Starts in a non-code section", `Execution begins in "${epSec.name}".`, { id: "T1027.002" });
  // Imports.
  const [irva] = dir(1); const imports = []; const fns = [];
  if (irva) { let d = off(irva);
    for (let k = 0; d > 0 && k < 256; k++, d += 20) {
      const oft = u32(b, d), nm = u32(b, d + 12), ft = u32(b, d + 16); if (!oft && !nm && !ft) break;
      const dname = cstr(b, off(nm), 128); const list = []; let t = off(oft || ft);
      for (let q = 0; t > 0 && q < 2000 && fns.length < 6000; q++) {
        const lo = u32(b, t), hi = p64 ? u32(b, t + 4) : 0; t += p64 ? 8 : 4; if (!lo && !hi) break;
        if ((p64 ? hi & 0x80000000 : lo & 0x80000000)) { list.push(`#${lo & 0xffff}`); continue; }
        const fn = cstr(b, off(lo) + 2, 200); if (fn) { list.push(fn); fns.push(fn); }
      }
      if (dname) imports.push([dname, list]);
    } }
  r.imports = imports.map(([d, l]) => [d, l.slice(0, 200)]);
  r.fact("Imports", `${fns.length} functions from ${imports.length} libraries`);
  const hit = new Map();
  for (const f of fns) for (const [rx, sev, t, id] of API) if (rx.test(f)) { const o = hit.get(t) || { sev, id, fns: [] }; if (o.fns.length < 6) o.fns.push(f); hit.set(t, o); }
  for (const [t, o] of hit) r.add(o.sev, t, o.fns.join(", "), { id: o.id });
  if (!dir(14)[0] && fns.length && fns.length < 12 && fns.some((f) => /^(LoadLibrary|GetProcAddress)/.test(f))) r.add("med", "Hardly any imports", `Only ${fns.length} functions, including LoadLibrary or GetProcAddress, so the rest are looked up at run time. Typical of packed code.`, { id: "T1027.007" });
  // Signature and overlay.
  const [soff, ssize] = dir(4);
  r.fact("Signature", ssize ? "Has an Authenticode block (not verified here)" : "Not signed");
  if (!ssize && !dll) r.add("info", "Not digitally signed", "Most commercial software is signed. Unsigned isn't proof of anything, but worth noting.");
  const end = secs.reduce((m, s) => Math.max(m, s.rp + s.rs), 0); const tail = b.length - end - (ssize && soff >= end ? ssize : 0);
  if (end && tail > 4096) r.add("low", "Extra data appended", `${tail.toLocaleString()} bytes after the last section. Installers do this; so do droppers.`, { id: "T1027.009" });
  r.fact("Protections", [dllc & 0x40 ? "ASLR" : "", dllc & 0x100 ? "DEP" : "", dllc & 0x4000 ? "CFG" : ""].filter(Boolean).join(", ") || "none");
  r.fact("Entropy", entropy(b.subarray(0, 8e6)).toFixed(2) + " / 8");
  stringScan(b, r);
}
const c3 = (c) => `${c & 0x40000000 ? "R" : "-"}${c & 0x80000000 ? "W" : "-"}${c & 0x20000000 ? "X" : "-"}`;
function stringScan(b, r, where = "", markers = false) {
  const strs = strings(b.length > 8e6 ? b.subarray(0, 8e6) : b, 6, 8000).join("\n");
  ruleScan(strs, r, where);
  if (markers) for (const [rx, why] of MARKERS) if (rx.test(strs)) r.add("low", why, "Found in the file's text strings.", { where });
}

// ---------- OLE / Compound File (old Office, MSI, vbaProject.bin) ----------
function cfb(b) {
  if (!starts(b, [0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1])) throw new Error("not a compound file");
  const ss = 1 << u16(b, 0x1e), ms = 1 << u16(b, 0x20); if (ss < 128 || ss > 65536 || ms > ss) throw new Error("bad sector size");
  const sec = (n) => (n + 1) * ss;
  const difat = []; for (let i = 0; i < 109; i++) { const v = u32(b, 0x4c + i * 4); if (v < 0xfffffffa) difat.push(v); }
  let dn = u32(b, 0x44); for (let k = 0; dn < 0xfffffffa && k < 4096; k++) { const o = sec(dn); for (let i = 0; i < ss / 4 - 1; i++) { const v = u32(b, o + i * 4); if (v < 0xfffffffa) difat.push(v); } dn = u32(b, o + ss - 4); }
  const fat = []; for (const f of difat.slice(0, 50000)) { const o = sec(f); for (let i = 0; i < ss / 4; i++) fat.push(u32(b, o + i * 4)); }
  const chain = (start, table = fat, max = 1e6) => { const out = []; const seen = new Set(); let n = start; while (n < 0xfffffffa && !seen.has(n) && out.length < max) { seen.add(n); out.push(n); n = table[n] ?? 0xfffffffe; } return out; };
  const read = (start, size) => { const parts = []; let got = 0; for (const n of chain(start)) { const o = sec(n); if (o >= b.length) break; parts.push(b.subarray(o, Math.min(o + ss, b.length))); got += ss; if (got >= size) break; } return concat(parts).subarray(0, size); };
  const dirBytes = read(u32(b, 0x30), 1 << 24);
  const ents = [];
  for (let o = 0; o + 128 <= dirBytes.length && ents.length < 20000; o += 128) {
    const nl = u16(dirBytes, o + 0x40); const type = dirBytes[o + 0x42];
    ents.push({ name: utf16le(dirBytes, o, o + Math.min(nl, 64)), type, l: u32(dirBytes, o + 0x44), rr: u32(dirBytes, o + 0x48), ch: u32(dirBytes, o + 0x4c), start: u32(dirBytes, o + 0x74), size: u32(dirBytes, o + 0x78), clsid: [...dirBytes.subarray(o + 0x50, o + 0x60)] });
  }
  const root = ents[0]; if (!root || root.type !== 5) throw new Error("no root entry");
  const cutoff = u32(b, 0x38) || 4096;
  const minifat = []; for (const n of chain(u32(b, 0x3c))) { const o = sec(n); for (let i = 0; i < ss / 4; i++) minifat.push(u32(b, o + i * 4)); }
  const ministream = read(root.start, root.size);
  const stream = (e) => {
    const size = Math.min(e.size, 64 * 1024 * 1024);
    if (size < cutoff) { const parts = []; for (const n of chain(e.start, minifat)) { parts.push(ministream.subarray(n * ms, n * ms + ms)); if (parts.length * ms >= size) break; } return concat(parts).subarray(0, size); }
    return read(e.start, size);
  };
  // Walk the red-black tree to give every entry a path.
  const paths = []; const seen = new Set();
  const walk = (id, parent) => { const stack = [id]; while (stack.length) { const i = stack.pop(); if (i >= ents.length || seen.has(i)) continue; seen.add(i); const e = ents[i]; e.path = parent ? parent + "/" + e.name : e.name; paths.push(e); stack.push(e.l, e.rr); if (e.type === 1) walk(e.ch, e.path); } };
  walk(root.ch, "");
  return { ents: paths.filter((e) => e.type === 1 || e.type === 2), stream, root };
}
/** MS-OVBA decompression of a VBA module (or the dir stream). */
export function ovba(b, start = 0, cap = 2 * 1024 * 1024) {
  if (b[start] !== 1) throw new Error("not a compressed container");
  const out = []; let pos = start + 1;
  while (pos + 1 < b.length && out.length < cap) {
    const hdr = b[pos] | (b[pos + 1] << 8); if (((hdr >> 12) & 7) !== 3) break;
    const end = Math.min(b.length, pos + (hdr & 0x0fff) + 3); pos += 2; const base = out.length;
    if (!(hdr & 0x8000)) { for (let i = 0; i < 4096 && pos < b.length; i++) out.push(b[pos++]); continue; }
    while (pos < end) {
      const flags = b[pos++];
      for (let bit = 0; bit < 8 && pos < end; bit++) {
        if (!((flags >> bit) & 1)) { out.push(b[pos++]); continue; }
        const tok = b[pos] | (b[pos + 1] << 8); pos += 2;
        const d = out.length - base; let bc = 4; while ((1 << bc) < d) bc++;
        const lenMask = 0xffff >> bc; const len = (tok & lenMask) + 3; const offv = (tok >> (16 - bc)) + 1;
        const from = out.length - offv; if (from < 0) throw new Error("bad copy token");
        for (let i = 0; i < len; i++) out.push(out[from + i]);
      }
    }
  }
  return Uint8Array.from(out.slice(0, cap));
}
const ATTR = [0x00, 0x41, 0x74, 0x74, 0x72, 0x69, 0x62, 0x75, 0x74]; // flag byte, then "Attribut"
function findModule(s) { for (let i = 0; i + 12 < s.length; i++) if (s[i] === 1 && ((s[i + 2] >> 4) & 7) === 3 && starts(s, ATTR, i + 3)) return i; return -1; }
const VBA_RULES = [
  [/\b(?:Auto_?Open|AutoExec|AutoClose|AutoNew|Document_Open|Document_Close|DocumentOpen|Workbook_Open|Workbook_Activate|Workbook_BeforeClose|Auto_Close|Presentation_Open|InkPicture1_Painted|\w+_(?:Layout|Painting|Painted|GotFocus|Resize|Change|Click))\b/i, "high", "Runs automatically", "The macro starts on its own when the file opens or changes, before anyone clicks.", "T1204.002"],
  [/\bShell\s*\(|\bShell\s+["\w]|\.Run\b|\.Exec\b|ShellExecute|WScript\.Shell|Shell\.Application|Win32_Process|MacScript|AppleScriptTask/i, "high", "Starts other programs", "", "T1059.005"],
  [/MSXML2\.(?:Server)?XMLHTTP|WinHttp\.WinHttpRequest|URLDownloadToFile|InternetExplorer\.Application|Microsoft\.XMLHTTP/i, "high", "Downloads from the internet", "", "T1105"],
  [/ADODB\.Stream|SaveToFile|\bOpen\s+[^\n]{1,120}\s+For\s+(?:Binary|Output)|\.CreateTextFile|FileCopy/i, "med", "Writes files to disk", "", "T1105"],
  [/CreateObject\s*\(|GetObject\s*\(/i, "med", "Creates Windows objects", "", "T1559.001"],
  [/\bDeclare\s+(?:PtrSafe\s+)?(?:Function|Sub)\b[^\n]*\bLib\b/i, "high", "Calls Windows functions directly", "Declares raw Windows API functions, sometimes used to run shellcode.", "T1106"],
  [/VirtualAlloc|RtlMoveMemory|CreateThread|EnumSystemCodePages|CallWindowProc/i, "high", "Shellcode loader functions", "", "T1055"],
  [/(?:Chr[BW]?\$?\s*\(\s*\d+\s*\)\s*&\s*){10,}|StrReverse|Replace\s*\([^)]{0,80}\)\s*&/i, "med", "Obfuscated strings", "Text is assembled character by character or reversed to hide it.", "T1027"],
  [/\bEnviron\s*\(|\bAppData\b|\bTEMP\b/i, "low", "Reads environment paths", "", "T1082"],
  [/\bKill\s+|\.DeleteFile|Application\.DisplayAlerts\s*=\s*False/i, "low", "Deletes files or hides warnings", "", "T1070.004"],
];
function vbaScan(src, r, where) {
  for (const [rx, sev, t, d, id] of VBA_RULES) { const m = rx.exec(src); if (m) r.add(sev, t === "Runs automatically" ? `Macro that runs automatically (${m[0]})` : `Macro ${t.charAt(0).toLowerCase() + t.slice(1)}`, d, { id, ev: clip(lineAt(src, m.index), 180), where }); }
  ruleScan(src, r, where);
}
async function ole(b, r, name, inner = "") {
  const c = cfb(b);
  const names = c.ents.map((e) => e.path);
  r.parts = (r.parts || []).concat(c.ents.slice(0, 200).map((e) => ({ name: (inner ? inner + ": " : "") + e.path, size: e.type === 2 ? e.size : null })));
  const rootCls = c.root.clsid.map((x) => x.toString(16).padStart(2, "0")).join("");
  if (rootCls === "84100c0000000000c000000000000046") { r.label = "Windows Installer package (MSI)"; r.add("med", "Installer package", "Installers run their own code, often with admin rights. Only run ones from a vendor you trust.", { id: "T1218.007" }); }
  else if (names.some((n) => /^__substg1\.0_/i.test(n))) r.label = "Outlook message (.msg)";
  else if (names.includes("WordDocument")) r.label = "Word document (old format)";
  else if (names.some((n) => /^(Workbook|Book)$/.test(n))) r.label = "Excel workbook (old format)";
  else if (names.includes("PowerPoint Document")) r.label = "PowerPoint (old format)";
  // VBA macros.
  const mods = c.ents.filter((e) => e.type === 2 && /(^|\/)VBA\/[^/]+$/i.test(e.path) && !/\/(dir|_VBA_PROJECT|__SRP_\d+|PROJECT(wm|lk)?)$/i.test(e.path));
  let found = 0;
  for (const e of mods.slice(0, 200)) {
    const s = c.stream(e); const at = findModule(s); if (at < 0) continue;
    let src = ""; try { src = new TextDecoder("windows-1252").decode(ovba(s, at)); } catch { continue; }
    found++; const nm = e.path.split("/").pop();
    const code = src.split(/\r?\n/).filter((l) => !/^Attribute VB_/.test(l)).join("\n").trim();
    if (code) { r.snip(`Macro: ${nm}${inner ? ` (in ${inner})` : ""}`, code, "vba"); vbaScan(code, r, nm); }
  }
  if (found) r.add("med", `Contains ${found} macro module${found > 1 ? "s" : ""}`, "VBA code is shown below as text. Don't enable editing or content on a file you weren't expecting.", { id: "T1137" });
  else if (mods.length || names.some((n) => /(^|\/)(Macros|_VBA_PROJECT_CUR)(\/|$)/i.test(n))) r.add("med", "Has a macro storage", "Macro parts exist, but no readable code was found (it may be stomped or protected).", { id: "T1137" });
  if (names.some((n) => /(^|\/)PROJECT$/i.test(n)) && mods.length && !found) r.add("high", "Possible VBA stomping", "The macro project exists but its source is missing, a trick that hides the real compiled code from tools like this.", { id: "T1564.007" });
  // Excel 4.0 (XLM) macro sheets in the old BIFF workbook.
  const wb = c.ents.find((e) => /^(Workbook|Book)$/.test(e.path));
  if (wb) { const s = c.stream(wb); let p = 0, n = 0, hidden = 0;
    let enc = false;
    for (let k = 0; p + 4 <= s.length && k < 200000; k++) { const id = u16(s, p), len = u16(s, p + 2); if (id === 0x2f) enc = true; if (id === 0x85 && len >= 8) { const dt = s[p + 9], st = s[p + 8] & 3; if (dt === 1) { n++; if (st) hidden++; } } p += 4 + len; }
    if (n) r.add("high", `Excel 4.0 macro sheet${n > 1 ? "s" : ""}${hidden ? ", hidden" : ""}`, "An old macro language that many tools ignore. Hidden macro sheets are a classic malware trick.", { id: "T1564.004" });
    if (enc) r.add("info", "Workbook is password-encrypted", "Its contents can't be read here. Malware uses the default 'VelvetSweatshop' password so the file opens without asking.", { id: "T1027.013" });
  }
  // Equation Editor and embedded packages.
  if (c.ents.some((e) => /Equation Native/i.test(e.name))) r.add("high", "Equation Editor object", "The old Equation Editor is behind CVE-2017-11882, still one of the most exploited Office bugs.", { id: "T1203" });
  for (const e of c.ents.filter((x) => /\x01Ole10Native$/i.test(x.name)).slice(0, 10)) {
    const s = c.stream(e); const label = cstr(s, 6, 260); const path = cstr(s, 6 + label.length + 1, 260);
    r.add(/\.(exe|scr|js|vbs|hta|lnk|bat|cmd|ps1|dll|wsf|jar)$/i.test(label + path) ? "high" : "med", "Embedded package", `Carries ${clip(label || path || "a file", 80)}. Double-clicking an embedded package runs it.`, { id: "T1027.006" });
  }
  if (!inner) stringScan(b, r);
}

// ---------- ZIP and Office (OOXML) ----------
function zipDir(b) {
  let eocd = -1; for (let i = b.length - 22; i >= Math.max(0, b.length - 65557); i--) if (b[i] === 0x50 && b[i + 1] === 0x4b && b[i + 2] === 5 && b[i + 3] === 6) { eocd = i; break; }
  if (eocd < 0) throw new Error("ZIP directory not found");
  const n = Math.min(u16(b, eocd + 10), LIMITS.zipEntries); let p = u32(b, eocd + 16); const out = [];
  for (let k = 0; k < n && p + 46 <= b.length; k++) {
    if (u32(b, p) !== 0x02014b50) break;
    const flags = u16(b, p + 8), method = u16(b, p + 10), csize = u32(b, p + 20), usize = u32(b, p + 24), nl = u16(b, p + 28), xl = u16(b, p + 30), cl = u16(b, p + 32), lho = u32(b, p + 42);
    const name = (flags & 0x800 ? new TextDecoder() : L1).decode(b.subarray(p + 46, p + 46 + nl));
    out.push({ name, flags, method, csize, usize, lho, enc: !!(flags & 1) }); p += 46 + nl + xl + cl;
  }
  return out;
}
async function zipRead(b, e, r, cap = 4 * 1024 * 1024) {
  if (e.enc) return null; const p = e.lho; if (u32(b, p) !== 0x04034b50) return null;
  const ds = p + 30 + u16(b, p + 26) + u16(b, p + 28); const raw = b.subarray(ds, Math.min(b.length, ds + e.csize));
  if (e.method === 0) return raw.subarray(0, cap);
  if (e.method !== 8 || r.budget <= 0) return null;
  try { const o = await inflate(raw, "deflate-raw", Math.min(cap, r.budget)); r.budget -= o.bytes.length; return o.bytes; } catch { return null; }
}
const RUNNABLE = /\.(exe|scr|com|pif|cpl|dll|js|jse|vbs|vbe|wsf|wsh|hta|lnk|bat|cmd|ps1|psm1|msi|msix|appx|appinstaller|jar|reg|chm|iso|img|vhdx?|one|xll|url|library-ms|search-ms|svg|html?)$/i;
async function zip(b, r, name) {
  const ents = zipDir(b);
  const has = (rx) => ents.some((e) => rx.test(e.name));
  if (has(/^\[Content_Types\]\.xml$/)) { await ooxml(b, ents, r, name); return "ooxml"; }
  r.parts = ents.slice(0, 300).map((e) => ({ name: e.name, size: e.usize, enc: e.enc }));
  r.fact("Files inside", ents.length.toLocaleString());
  const enc = ents.filter((e) => e.enc).length;
  if (enc) r.add("med", "Password-protected archive", `${enc} file${enc > 1 ? "s are" : " is"} encrypted, so email gateways and antivirus can't look inside. Look for the password in the email body: that's the tell.`, { id: "T1027.013" });
  for (const e of ents) {
    const base = e.name.split("/").pop();
    if (/(^|\/)\.\.(\/|$)|^\//.test(e.name)) r.add("high", "Path traversal in a file name", `"${clip(e.name, 80)}" would write outside the folder it's extracted to.`, { id: "T1105" });
    if (/\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt)\.[a-z0-9]{2,5}$/i.test(base) && RUNNABLE.test(base)) r.add("high", "Double extension inside", `${clip(base, 80)}`, { id: "T1036.007" });
    else if (RUNNABLE.test(base)) r.add(ents.length <= 3 ? "high" : "med", "Runnable file inside", `${clip(base, 80)}${ents.length <= 3 ? ". An archive holding just one runnable file is a typical malware delivery." : ""}`, { id: "T1204.002" });
    if (e.csize && e.usize / e.csize > 1000 && e.usize > 1e8) r.add("med", "Decompression bomb", `${clip(base, 60)} expands ${Math.round(e.usize / e.csize)} times.`, { id: "T1499" });
  }
  if (ents.length && ents.every((e) => e.name.endsWith("/") || RUNNABLE.test(e.name)) && !enc) r.add("med", "Only runnable content", "Nothing in here is a plain document.", { id: "T1204.002" });
  // One level down: look inside small runnable or Office files that aren't encrypted.
  for (const e of ents.filter((x) => !x.enc && /\.(lnk|js|jse|vbs|vbe|hta|bat|cmd|ps1|wsf|docm|xlsm|doc|xls|pdf|html?|svg|url)$/i.test(x.name)).slice(0, 6)) {
    const inner = await zipRead(b, e, r, 8 * 1024 * 1024); if (!inner) continue;
    const k = sniff(inner, e.name); const where = e.name.split("/").pop();
    if (k === "lnk") lnk(inner, r, where); else if (k === "text") script(inner, r, e.name, where); else if (k === "pdf") await pdf(inner, r); else if (k === "ole") await ole(inner, r, e.name, where);
    else if (k === "zip") { try { const sub = zipDir(inner); if (sub.some((x) => /^\[Content_Types\]\.xml$/.test(x.name))) await ooxml(inner, sub, r, where, true); } catch { /* not Office */ } }
  }
  if (r.parts.length && !r.findings.some((f) => SEV[f.sev] >= 2)) r.notes.push("Only file names, sizes and a handful of small files inside were checked.");
  return "zip";
}
async function ooxml(b, ents, r, name, nested = false) {
  const has = (rx) => ents.filter((e) => rx.test(e.name));
  if (!nested) { r.parts = ents.slice(0, 300).map((e) => ({ name: e.name, size: e.usize })); r.fact("Parts", ents.length); }
  const app = has(/^word\//).length ? "Word" : has(/^xl\//).length ? "Excel" : has(/^ppt\//).length ? "PowerPoint" : has(/^visio\//).length ? "Visio" : "Office";
  if (!nested) r.label = `${app} document`;
  for (const v of has(/vbaProject\.bin$/i)) {
    const bytes = await zipRead(b, v, r, 32 * 1024 * 1024);
    if (bytes) { try { await ole(bytes, r, v.name, v.name.split("/").pop()); } catch { r.add("med", "Contains macros", "A macro project is present but couldn't be read."); } }
    if (!r.findings.some((f) => /^Contains \d+ macro|macro storage/i.test(f.t))) r.add("med", "Contains macros", "vbaProject.bin is present.", { id: "T1137" });
  }
  if (has(/^xl\/macrosheets\//).length) r.add("high", "Excel 4.0 macro sheet", "An old macro language that many tools ignore.", { id: "T1564.004" });
  if (has(/activeX\//i).length) r.add("med", "ActiveX controls", "Embedded controls can run code and auto-fire events.", { id: "T1559.001" });
  for (const e of has(/embeddings\/.+\.bin$/i).slice(0, 6)) { const s = await zipRead(b, e, r); if (s && starts(s, [0xd0, 0xcf, 0x11, 0xe0])) { try { await ole(s, r, e.name, e.name.split("/").pop()); } catch { /* damaged */ } } }
  if (has(/embeddings\/.+\.(exe|js|vbs|hta|bat|ps1|lnk)$/i).length) r.add("high", "Embedded runnable file", "", { id: "T1027.006" });
  // Relationship files: external targets, remote templates.
  for (const e of has(/_rels\/.*\.rels$/i).slice(0, 60)) {
    const x = await zipRead(b, e, r, 1024 * 1024); if (!x) continue; const s = new TextDecoder().decode(x);
    for (const m of s.matchAll(/<Relationship\b[^>]*>/gi)) {
      const tag = m[0]; if (!/TargetMode\s*=\s*"External"/i.test(tag)) continue;
      const target = ((tag.match(/Target\s*=\s*"([^"]*)"/i) || [])[1] || "").replace(/&amp;/g, "&"); const type = (tag.match(/Type\s*=\s*"([^"]*)"/i) || [])[1] || "";
      if (/attachedTemplate/i.test(type)) r.add("high", "Loads a template from the internet", `Remote template injection: ${clip(target, 120)}`, { id: "T1221" });
      else if (/oleObject|frame|subDocument/i.test(type)) r.add("high", "Loads an external object", `${type.split("/").pop()}: ${clip(target, 120)}${/^mhtml:|!x-usc:/i.test(target) ? " (the MSHTML trick behind CVE-2021-40444)" : ""}`, { id: "T1221" });
      else if (!/hyperlink/i.test(type)) r.add("low", "External resource", `${type.split("/").pop()}: ${clip(target, 120)}`);
      r.url(target);
    }
  }
  // DDE fields in the main document.
  for (const e of has(/^(word\/document\.xml|xl\/externalLinks\/.+\.xml)$/i)) {
    const x = await zipRead(b, e, r, 6 * 1024 * 1024); if (!x) continue; const s = new TextDecoder().decode(x);
    const instr = [...s.matchAll(/<w:instrText[^>]*>([^<]*)<\/w:instrText>/g)].map((m) => m[1]).join("") + [...s.matchAll(/<w:fldSimple[^>]*w:instr="([^"]*)"/g)].map((m) => m[1]).join(" ");
    if (/\bDDE(?:AUTO)?\b/i.test(instr) || /ddeService|<ddeLink/i.test(s)) r.add("high", "DDE field", `Can run a command when the document opens: ${clip(instr || "ddeLink", 120)}`, { id: "T1559.002" });
    for (const m of s.matchAll(/w:hyperlink[^>]*r:id|HYPERLINK\s+"([^"]+)"/g)) if (m[1]) r.url(m[1]);
  }
  if (/\.(docm|xlsm|pptm|dotm|xlam|ppsm|potm)$/i.test(name)) r.fact("Format", "Macro-enabled");
}

// ---------- RTF ----------
function rtf(b, r) {
  const s = latin1(b, 0, Math.min(b.length, 32 * 1024 * 1024));
  const objs = [...s.matchAll(/\\object\b/g)].length, data = /\\objdata\b/.test(s);
  if (objs || data) r.add("med", `${objs || 1} embedded object${objs > 1 ? "s" : ""}`, "RTF files are a favourite wrapper for Office exploits.", { id: "T1027.006" });
  if (/\\objupdate\b/.test(s)) r.add("high", "Object set to update on open", "\\objupdate makes Word load the embedded object automatically.", { id: "T1203" });
  const hex = s.replace(/[\s{}]|\\[a-z]+-?\d* ?/gi, "").toLowerCase();
  if (/4571756174696f6e2e33|0002ce02-?0000-?0000-?c000|02ce020000000000c000000000000046/.test(hex + s.toLowerCase())) r.add("high", "Equation Editor object", "Behind CVE-2017-11882, still one of the most exploited Office bugs.", { id: "T1203" });
  if (/7061636b616765/.test(hex) || /\\objclass\s+Package/i.test(s)) r.add("high", "Embedded package", "Can carry a runnable file.", { id: "T1027.006" });
  const tm = s.match(/\\\*\\template\s+([^}\s]+)/i); if (tm) { r.add("high", "Loads a remote template", clip(tm[1], 120), { id: "T1221" }); r.url(tm[1]); }
  if (/\\objocx|\\objautlink/.test(s)) r.add("med", "Linked or ActiveX object", "", { id: "T1559.001" });
  if (/[{}]{4,}\\?\*?\\?[a-z]{20,}/.test(s.slice(0, 200000)) || s.length > 1e5 && (s.match(/\\'[0-9a-f]{2}/g) || []).length > s.length / 20) r.add("low", "Heavily padded or escaped", "Obfuscation that breaks naive parsers.", { id: "T1027" });
  ruleScan(s.slice(0, 4e6), r);
}

// ---------- shortcut (.lnk) ----------
function lnk(b, r, where = "") {
  const flags = u32(b, 0x14), show = u32(b, 0x3c); let p = 0x4c;
  if (flags & 1) p += 2 + u16(b, p);
  let target = "";
  if (flags & 2) { const size = u32(b, p); const lbp = u32(b, p + 0x10); if (lbp) target = cstr(b, p + lbp, 520); const nvo = u32(b, p + 0x14); if (!target && nvo) target = cstr(b, p + nvo + u32(b, p + nvo + 8), 260); p += size; }
  const uni = !!(flags & 0x80); const strs = {};
  for (const [bit, key] of [[0x4, "Description"], [0x8, "Relative path"], [0x10, "Working folder"], [0x20, "Arguments"], [0x40, "Icon"]]) {
    if (!(flags & bit)) continue; const n = u16(b, p); p += 2;
    strs[key] = uni ? utf16le(b, p, p + n * 2) : latin1(b, p, p + n); p += uni ? n * 2 : n;
  }
  if (!target) { const s = strings(b, 6, 300).join("\n"); target = (s.match(/[A-Z]:\\[^\n]{3,200}\.(?:exe|com|bat|cmd|vbs|js|ps1|hta)/i) || [""])[0]; }
  const tgt = target || strs["Relative path"] || "";
  const pre = where ? `${where}: ` : "";
  r.fact(`${pre}Points to`, tgt || "(not stored)"); if (strs["Arguments"] != null) r.fact(`${pre}Arguments`, clip(strs["Arguments"], 300));
  for (const k of ["Working folder", "Icon", "Description"]) if (strs[k]) r.fact(`${pre}${k}`, clip(strs[k], 160));
  if (strs["Arguments"]) r.snip(`Shortcut command${where ? ` (${where})` : ""}`, `${tgt} ${strs["Arguments"]}`.trim(), "cmd");
  const cmd = `${tgt} ${strs["Arguments"] || ""}`;
  if (/\\?(?:cmd|powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|msiexec|conhost|forfiles|curl|schtasks|wmic)(?:\.exe)?\b/i.test(tgt) || /^(?:cmd|powershell|mshta|wscript|cscript|rundll32|regsvr32)\b/i.test(strs["Relative path"] || "")) r.add("high", "Shortcut runs a command interpreter", `Opens ${clip(tgt.split("\\").pop() || strs["Relative path"], 40)} instead of a document.`, { id: "T1204.002", where });
  if ((strs["Arguments"] || "").length > 260) r.add("high", "Very long hidden arguments", `${strs["Arguments"].length} characters of arguments. Windows only shows the first 260 in Properties, so the rest is hidden.`, { id: "T1027.012", where });
  if (/^\s{20,}/.test(strs["Arguments"] || "")) r.add("high", "Arguments padded with spaces", "Pushes the real command out of view in the Properties box.", { id: "T1027.012", where });
  if (show === 7 || show === 2) r.add("med", "Opens minimised", "The command window starts minimised so the victim doesn't see it.", { id: "T1564.003", where });
  if (/\.(pdf|docx?|xlsx?|txt|jpg|png)$|imageres\.dll|shell32\.dll|msedge\.exe|acro/i.test(strs["Icon"] || "")) r.add("med", "Borrowed document icon", `Icon from ${clip(strs["Icon"], 60)}, so the shortcut looks like a document or browser link.`, { id: "T1036", where });
  ruleScan(cmd.replace(/\s+/g, " "), r, where);
}

// ---------- OneNote ----------
const FDSO = [0xe7, 0x16, 0xe3, 0xbd, 0x65, 0x26, 0x11, 0x45, 0xa4, 0xc4, 0x8d, 0x4d, 0x0b, 0x7a, 0x9e, 0xac];
function one(b, r) {
  let n = 0;
  for (let i = 0; i + 36 < b.length && n < 50; i++) {
    if (b[i] !== 0xe7 || !starts(b, FDSO, i)) continue;
    n++; const len = u32(b, i + 16); const s = b.subarray(i + 36, Math.min(b.length, i + 36 + Math.min(len, 1e7)));
    const head = latin1(s, 0, 4096).toLowerCase(); let what = "file";
    if (s[0] === 0x4d && s[1] === 0x5a) what = "Windows program";
    else if (/<hta:application|<script\b[^>]*language\s*=\s*["']?vbscript/.test(head)) what = "HTA script";
    else if (/^@echo|\bcmd(\.exe)? \/c\b|powershell/.test(head)) what = "batch or PowerShell script";
    else if (/wscript|createobject|<job\b/.test(head)) what = "Windows script";
    else if (starts(s, LNK_HEAD)) what = "shortcut";
    else if (starts(s, [0x89, 0x50, 0x4e, 0x47]) || starts(s, [0xff, 0xd8, 0xff])) continue;
    r.add(what === "file" ? "low" : "high", what === "file" ? "Embedded file" : `Embedded ${what}`, "OneNote pages can hide a 'double-click to view' button over an attached file. Attackers used this heavily in 2023.", { id: "T1204.002" });
    if (what !== "file") ruleScan(latin1(s, 0, 2e6), r, "embedded file");
  }
  r.fact("Embedded files", n || "none");
}

// ---------- scripts and HTML ----------
const SCRIPT_RULES = [
  [/<script\b/i, "info", "Contains script tags", ""],
  [/msSaveOrOpenBlob|URL\.createObjectURL\s*\(\s*new\s+Blob|\.download\s*=\s*["'][^"']+\.(?:zip|iso|img|exe|js|hta|lnk|vhd|one)/i, "high", "HTML smuggling", "The page builds a file in the browser and saves it, so it never crosses the email or web proxy as a file.", "T1027.006"],
  [/atob\s*\(\s*["'][A-Za-z0-9+/=]{400,}/, "med", "Decodes a large hidden blob", "", "T1140"],
  [/<input[^>]+type\s*=\s*["']?password/i, "med", "Asks for a password", "A local HTML file asking for a password is almost always a phishing page.", "T1566.001"],
  [/(?:fetch|\.open)\s*\(\s*["'](?:POST|https?:)|\$\.(?:ajax|post)\s*\(|XMLHttpRequest/i, "low", "Sends data to a server", "", "T1041"],
  [/window\.location(?:\.href)?\s*=|location\.replace\s*\(|<meta[^>]+http-equiv\s*=\s*["']?refresh/i, "low", "Redirects the browser", "", "T1204.001"],
  [/document\.write\s*\(\s*(?:unescape|atob|decodeURIComponent)/i, "high", "Writes hidden content into the page", "", "T1027"],
  [/<hta:application/i, "high", "HTML application (HTA)", "Runs with full user rights outside the browser sandbox.", "T1218.005"],
  [/new\s+ActiveXObject|WScript\.(?:Shell|CreateObject)|CreateObject\s*\(\s*["'](?:WScript|Shell|Scripting|MSXML2|ADODB|WinHttp)/i, "high", "Windows scripting objects", "Can run programs, read files or download.", "T1059.005"],
  [/\.Run\s*\(|\.Exec\s*\(|ShellExecute/i, "high", "Starts other programs", "", "T1059"],
  [/ADODB\.Stream|SaveToFile/i, "med", "Writes files to disk", "", "T1105"],
  [/\bExecute(?:Global)?\s*\(|\beval\s*\(/i, "med", "Runs text as code", "", "T1059"],
  [/(?:Chr[W]?\s*\(\s*\d+\s*\)\s*&\s*){10,}|(?:String\.fromCharCode\s*\([^)]{40,}\))|StrReverse/i, "med", "Obfuscated strings", "", "T1027"],
  [/(?:%[a-z0-9_]{1,12}:~-?\d+,\s*-?\d+%){8,}/i, "high", "Obfuscated batch variables", "The command is assembled from slices of variables to hide it.", "T1027.010"],
  [/\^[a-z]\^[a-z]\^[a-z]/i, "med", "Caret-escaped commands", "cmd ignores ^, so 'p^o^w^e^r^s^h^e^l^l' still runs.", "T1027.010"],
  [/del\s+[^\n]{0,20}%~f0|Remove-Item\s+[^\n]{0,40}\$(?:PSCommandPath|MyInvocation)/i, "med", "Deletes itself after running", "", "T1070.004"],
  [/[A-Za-z0-9+/]{800,}={0,2}/, "low", "Large Base64 blob", "Paste it into the Magic decoder to peel it.", "T1027"],
];
function script(b, r, name = "", where = "") {
  let text = (b[0] === 0xff && b[1] === 0xfe) || (b.length > 3 && b[1] === 0 && b[3] === 0) ? new TextDecoder("utf-16le").decode(b.subarray(0, 8e6)) : new TextDecoder().decode(b.subarray(0, 8e6));
  const e = ext(name); const low = text.slice(0, 4096).toLowerCase();
  const lang = { ps1: "PowerShell", psm1: "PowerShell", vbs: "VBScript", vbe: "Encoded VBScript", js: "JScript or JavaScript", jse: "Encoded JScript", hta: "HTML application", html: "HTML page", htm: "HTML page", svg: "SVG image", bat: "Batch script", cmd: "Batch script", wsf: "Windows Script File", url: "Internet shortcut", reg: "Registry file", sh: "Shell script", py: "Python script" }[e]
    || (/<svg\b/.test(low) ? "SVG image" : /<html|<!doctype html/.test(low) ? "HTML page" : /^@echo/.test(low) ? "Batch script" : /^\[internettshortcut\]|^\[internetshortcut\]/.test(low) ? "Internet shortcut" : "Text");
  if (!where) { r.label = lang; r.fact("Lines", text.split("\n").length.toLocaleString()); }
  const pre = where ? `${where}: ` : "";
  if (/^#@~\^/.test(text.trim())) r.add("high", `${pre}Encoded script (VBE or JSE)`, "Microsoft Script Encoder output: easily reversed, used only to hide code.", { id: "T1027" });
  for (const [rx, sev, t, d, id] of SCRIPT_RULES) { const m = rx.exec(text); if (m) r.add(sev, pre + t, d, { id, ev: clip(lineAt(text, m.index), 180), where }); }
  if (lang === "SVG image" && /<script\b|\bon[a-z]+\s*=/i.test(text)) r.add("high", `${pre}SVG image with script`, "Images shouldn't contain code. Scripted SVGs are used to redirect to phishing pages.", { id: "T1027.017" });
  if (lang === "Internet shortcut") { const u = (text.match(/^URL=(.+)$/im) || [])[1]; if (u) { r.fact(`${pre}Opens`, clip(u, 200)); r.url(u); if (/^file:|^\\\\|\.(?:exe|hta|js|vbs|lnk|url)\b/i.test(u)) r.add("high", `${pre}Shortcut to a remote file`, "Internet shortcuts pointing at file shares or programs are used to dodge SmartScreen.", { id: "T1553.005" }); } }
  ruleScan(text, r, where);
  if (where && text.trim()) r.snip(`${where}`, text.trim(), "txt");
}
