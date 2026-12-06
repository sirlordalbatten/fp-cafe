// Toolbox: static sandbox screen. The analysis itself lives in sandbox.js; this file only draws the report.
// The file is read in this tab and never opened, run, rendered or uploaded. Every value from the file is
// written as plain text (textContent), so nothing inside it can turn into markup or script on this page.
import { h, put, ext, copyText, fmtNum, icon } from "./core.js";
import { analyse, LIMITS } from "./sandbox.js";
import { hashes } from "./filetriage.js";
import { pivots, classify, defang } from "./ti.js";

const SEV_NAME = { high: "High", med: "Medium", low: "Low", info: "Note" };
const VERDICT = {
  danger: ["Dangerous signs", "This file does things legitimate files almost never do. Don't open it; report it."],
  suspicious: ["Worth a closer look", "Some features here are often abused. Check where it came from before anyone opens it."],
  quiet: ["Nothing obvious", "No red flags found. Static checks can't prove a file is safe, so still check the hash below."],
};
const attackURL = (id) => `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;
const size = (n) => (n >= 1048576 ? `${(n / 1048576).toFixed(1)} MB` : n >= 1024 ? `${(n / 1024).toFixed(1)} KB` : `${n} bytes`);

// A harmless demo: a PDF whose only script shows a message box. Built here, never opened.
async function samplePDF() {
  const js = 'app.alert("FP Cafe sandbox test: this line would run the moment the PDF opened.");\nvar link = "https://example.com/invoice";\napp.launchURL(link, true);';
  const z = new Uint8Array(await new Response(new Blob([js]).stream().pipeThrough(new CompressionStream("deflate"))).arrayBuffer());
  const t = (s) => new TextEncoder().encode(s);
  const parts = [t("%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n3 0 obj\n<< /Type /Page /Parent 2 0 R >>\nendobj\n"),
    t("4 0 obj\n<< /S /J#61vaScript /JS 5 0 R >>\nendobj\n"), t(`5 0 obj\n<< /Length ${z.length} /Filter /FlateDecode >>\nstream\n`), z, t("\nendstream\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n")];
  return new Blob(parts, { type: "application/pdf" });
}

export function sandboxTool(box) {
  const pick = h("input", { type: "file", id: "sbIn", class: "sr-only" });
  const zone = h("label.ft-drop.sb-drop", { for: "sbIn", tabindex: "0" }, icon("bug"), h("b", "Drop a suspicious file here, or choose one"),
    h("span.muted.small", "PDF, Office, shortcuts, programs, archives, OneNote, scripts and HTML. Up to 50 MB. Read in this tab only."));
  const demo = h("button.btn.ghost.sm", { type: "button" }, "Try a harmless sample PDF");
  const res = h("div.sb-res", { "aria-live": "polite" });
  const run = async (file, name = file?.name || "file") => {
    if (!file) return;
    if (file.size > LIMITS.file) { put(res, h("p.note.bad", "That file is over 50 MB. Hash it on your machine and look the hash up instead.")); return; }
    put(res, h("p.muted", `Taking ${name} apart…`));
    await new Promise((ok) => requestAnimationFrame(() => setTimeout(ok, 0)));
    try {
      const buf = new Uint8Array(await file.arrayBuffer());
      const [rep, hs] = await Promise.all([analyse(buf, name), hashes(buf)]);
      put(res, view(rep, hs, name, buf.length));
    } catch (e) { put(res, h("p.note.bad", "Couldn't read that file: " + String(e?.message || e).slice(0, 100))); }
  };
  pick.addEventListener("change", () => run(pick.files[0]));
  zone.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick.click(); } });
  zone.addEventListener("dragover", (e) => { e.preventDefault(); zone.classList.add("over"); });
  zone.addEventListener("dragleave", () => zone.classList.remove("over"));
  zone.addEventListener("drop", (e) => { e.preventDefault(); zone.classList.remove("over"); run(e.dataTransfer.files[0]); });
  demo.addEventListener("click", async () => run(await samplePDF(), "sample-invoice.pdf"));
  put(box, h("p.muted.small", "A static sandbox: it reads the file's structure and pulls out scripts, macros and commands as plain text. It never opens or runs the file, and nothing leaves your browser."),
    zone, pick, h("div.sb-demo", demo, h("span.muted.small", "Built on the spot: a PDF with a hidden auto-run script and a disguised keyword.")), res);
}

function view(r, hs, name, len) {
  const [vt, vd] = VERDICT[r.verdict];
  const counts = ["high", "med", "low"].map((s) => [s, r.findings.filter((f) => f.sev === s).length]).filter(([, n]) => n);
  const head = h(`div.sb-verdict.v-${r.verdict}`, icon(r.verdict === "quiet" ? "check" : "siren"),
    h("div", h("b.sb-vt", vt), h("p", vd), h("p.sb-meta", h("span.sb-type", r.label), h("span.sb-name", name), h("span", size(len)))),
    counts.length ? h("div.sb-counts", counts.map(([s, n]) => h(`span.sb-c.s-${s}`, h("b", String(n)), " ", SEV_NAME[s].toLowerCase()))) : null);
  const finds = r.findings.length ? h("ol.sb-finds", r.findings.map((f) => h(`li.s-${f.sev}`,
    h("span.sb-sev", SEV_NAME[f.sev]),
    h("div.sb-ft", h("b", f.t), f.where ? h("span.muted.small", ` in ${f.where}`) : null, f.d ? h("p", f.d) : null, f.ev ? h("code.sb-ev", f.ev) : null),
    f.id ? ext(attackURL(f.id), f.id, "sb-att") : h("span")))) : h("p.note.ok", "No findings.");
  const facts = h("dl.sb-facts", r.facts.map(([k, v]) => h("div", h("dt", k), h("dd", v))));
  const kw = r.keywords ? h("div.sb-kw", h("h4.fx-h", "PDF keywords"), h("div.sb-kws", r.keywords.map(([k, n]) => h(`span.sb-k${n ? ".on" : ""}${n && /JS|JavaScript|OpenAction|AA|Launch|EmbeddedFile/.test(k) ? ".hot" : ""}`, h("code", k), h("b", fmtNum(n)))))) : null;
  const code = r.code.length ? h("div.sb-code", h("h4.fx-h", "Code found inside"), h("p.muted.small", "Shown as text only. Nothing here was run."),
    r.code.map((c, i) => h("details.sb-snip", i < 3 ? { open: true } : null,
      h("summary", h("b", c.title), h("span.muted.small", ` ${size(c.size)}`)),
      h("div.sb-snipbar", h("button.btn.ghost.sm", { type: "button", onclick: () => copyText(c.text, "Code copied") }, "Copy")),
      h("pre.codebox.sb-pre", c.text)))) : null;
  const urls = r.urls.length ? h("div.sb-urls", h("h4.fx-h", `Web addresses (${r.urls.length})`),
    h("div.sb-snipbar", h("button.btn.ghost.sm", { type: "button", onclick: () => copyText(r.urls.map(defang).join("\n"), "Defanged links copied") }, "Copy defanged")),
    h("ul.sb-ul", r.urls.slice(0, 60).map((u) => h("li", h("code", defang(u)))))) : null;
  const secs = r.sections?.length ? h("details.sb-more", h("summary", `Sections (${r.sections.length})`),
    h("table.sb-tab", h("thead", h("tr", ["Name", "Size", "Entropy", "Access"].map((x) => h("th", x)))),
      h("tbody", r.sections.map((s) => h(`tr${s.ent > 7.2 ? ".hot" : ""}`, h("td", h("code", s.name)), h("td", size(s.size)), h("td", s.ent.toFixed(2)), h("td", h("code", s.flags))))))) : null;
  const imps = r.imports?.length ? h("details.sb-more", h("summary", `Imports (${r.imports.reduce((a, [, l]) => a + l.length, 0)} from ${r.imports.length} libraries)`),
    h("dl.sb-imps", r.imports.map(([d, l]) => h("div", h("dt", d), h("dd", l.join(", ") || "—"))))) : null;
  const parts = r.parts?.length ? h("details.sb-more", h("summary", `Contents (${r.parts.length}${r.parts.length >= 200 ? "+" : ""})`),
    h("ul.sb-ul", r.parts.map((p) => h("li", h("code", p.name), p.size != null ? h("span.muted.small", ` ${size(p.size)}`) : null, p.enc ? h("span.sb-lock", " encrypted") : null)))) : null;
  const piv = pivots(classify(hs.sha256)).slice(0, 7);
  const hash = h("div.sb-hash", h("h4.fx-h", "Has anyone seen it before?"),
    h("div.ft-hash", h("span.ft-alg", "SHA-256"), h("code", hs.sha256), h("button.btn.ghost.sm", { type: "button", onclick: () => copyText(hs.sha256, "SHA-256 copied") }, "Copy")),
    h("ul.pivots", piv.map(([l, u, why]) => h("li", ext(u, l), h("span.muted", why)))),
    h("p.muted.small", "These links search by hash only. Don't upload company files to public sandboxes: anyone can download them."));
  return h("div.sb-report", head,
    h("div.sb-grid", h("section.sb-main", h("h4.fx-h", "What it would try to do"), finds), h("aside.sb-side", h("h4.fx-h", "About the file"), facts, kw)),
    r.notes.length ? h("ul.sb-notes", r.notes.map((n) => h("li", n))) : null,
    code, urls, secs, imps, parts, hash);
}
