// CVE menu: every exploited and critical CVE from the last few months. New ones arrive from the live feed within minutes.
import { $, h, html, put, ago, store, on } from "../core.js";
import { load, cveList, classics, newSince, statusLine, byProduct, oneEach, when } from "../data.js";
import { liveStamp, freshStamp } from "../livepanel.js";
import { brief, urgencyPill } from "../cvebrief.js";
import { card, detail, isEdge, watchlist } from "../cvecard.js";
import { profile } from "../state.js";

const FILTERS = [["all", "All"], ["week", "This week"], ["kev", "Exploited"], ["ran", "Ransomware"], ["crit", "Critical"], ["edge", "Edge devices"], ["mine", "My stack"], ["watch", "Watchlist"]];
const SORTS = [["heat", "Hottest"], ["new", "Newest"], ["epss", "Most likely exploited"], ["cvss", "Highest CVSS"]];
let list = [], filter = "all", sort = "heat", query = "", shown = 24, fresh = new Set(), mark = () => {};
let jiSort = "new", jiShown = 6, jiData = null;

export async function mount(sec) {
  html(sec, `<div class="vh"><h1>The CVE menu</h1><p>Every known-exploited and critical CVE from the last few months, plus each new CVE within minutes of the CVE Program publishing it. Tap any CVE for the gist: what's weak, who can hit it, what fixes it and how soon.</p></div>
  <p class="muted small" id="menuStatus"></p>
  <section class="panel justin" aria-labelledby="jiH"><div class="ph"><h3 id="jiH">Just in, explained</h3><span class="muted small" id="jiUpd"></span></div>
    <div class="ji-bar"><div class="seg" id="jiSeg" role="group" aria-label="Order"><button data-s="new" class="on" aria-pressed="true">Newest</button><button data-s="urgent" aria-pressed="false">Most urgent</button></div>
    <span class="muted small">Repeats from one product are folded together.</span></div>
    <ol class="jilist" id="jiList"></ol><div class="row center"><button class="btn ghost sm" id="jiMore" hidden>Show more</button></div></section>
  <section class="panel patchfirst" aria-labelledby="pfH"><div class="ph"><h3 id="pfH">Patch first</h3><span class="muted small">Exploited in the wild, newest and most dangerous first. Ransomware use and internet-facing devices jump the queue.</span></div><ol class="pf" id="pfList"></ol></section>
  <div class="filters"><input class="search" id="mq" type="search" placeholder="Search CVE, vendor or product" aria-label="Search the menu">
    <div class="seg" id="mf" role="group" aria-label="Filter"></div><label class="sortl">Sort <select id="ms"></select></label></div>
  <div class="cards" id="menuList"></div>
  <div class="row center"><button class="btn" id="menuMore" hidden>Show more</button></div>
  <h2 class="sub">Aged classics</h2><p class="muted">The bugs that cancelled our weekends. Still worth knowing cold.</p>
  <div class="cards" id="menuOld"></div>`);
  put($("#mf"), FILTERS.map(([k, l]) => h("button" + (k === filter ? ".on" : ""), { dataset: { f: k }, "aria-pressed": String(k === filter) }, l)));
  put($("#ms"), SORTS.map(([k, l]) => h("option", { value: k }, l)));
  $("#mf").addEventListener("click", (e) => { const b = e.target.closest("button"); if (!b) return; filter = b.dataset.f; shown = 24;
    [...$("#mf").children].forEach((x) => { x.classList.toggle("on", x === b); x.setAttribute("aria-pressed", String(x === b)); }); render(); });
  $("#ms").addEventListener("change", () => { sort = $("#ms").value; render(); });
  $("#mq").addEventListener("input", () => { query = $("#mq").value.trim().toLowerCase(); shown = 24; render(); });
  $("#menuMore").addEventListener("click", () => { shown += 24; render(); });
  $("#jiSeg").addEventListener("click", (e) => { const b = e.target.closest("button"); if (!b) return; jiSort = b.dataset.s; jiShown = 6;
    [...$("#jiSeg").children].forEach((x) => { x.classList.toggle("on", x === b); x.setAttribute("aria-pressed", String(x === b)); }); justIn(jiData); });
  $("#jiMore").addEventListener("click", () => { jiShown += 8; justIn(jiData); });
  await refresh(); classicsUI();
}
export async function refresh() {
  const c = await load("cves");
  list = cveList(c);
  $("#menuStatus").textContent = c?.generated ? `${list.length} CVEs · full refresh ${ago(c.generated)}, ${liveStamp()} · sources: CISA KEV, NVD, FIRST EPSS. ${statusLine(c)}` : statusLine(c);
  const ns = newSince("menu", list.map((x) => x.id)); fresh = ns.fresh; mark = ns.mark;
  render(); patchFirst(); justIn(c);
}
const RANK = { now: 0, week: 1, check: 2, cycle: 3 };
function justIn(c) {
  const box = $("#jiList"); if (!box) return; jiData = c;
  const full = new Map(list.map((x) => [x.id, x]));
  const kev = (c?.kev || []).map((k) => ({ ...(full.get(k.id) || k), when: k.added, tag: "exploited" }));
  const nvd = (c?.nvd || []).map((k) => ({ ...(full.get(k.id) || k), ...k, when: k.published, tag: "new" }));
  const seen = new Set();
  let rows = [...kev, ...nvd].filter((x) => x.when && !seen.has(x.id) && seen.add(x.id))
    .sort((a, b) => b.when.localeCompare(a.when)).slice(0, 300).map((x) => ({ ...x, b: brief(x) }));
  const newest = rows[0]?.when || "";
  let groups = byProduct(rows);
  if (jiSort === "urgent") groups = groups.map((g) => ({ ...g, items: [...g.items].sort((a, b) => RANK[a.b.urgency.level] - RANK[b.b.urgency.level]) }))
    .sort((a, b) => RANK[a.items[0].b.urgency.level] - RANK[b.items[0].b.urgency.level] || b.items[0].when.localeCompare(a.items[0].when));
  $("#jiUpd").textContent = freshStamp(newest);
  $("#jiMore").hidden = groups.length <= jiShown;
  const timeEl = (x) => h("time", { title: x.when.length > 10 ? new Date(x.when).toLocaleString() : x.when }, (x.tag === "exploited" ? "added " : "") + when(x.when));
  put(box, groups.length ? groups.slice(0, jiShown).map((g) => {
    const [x, ...more] = g.items;
    return h("li.ji-g",
      h("button.ji", { type: "button", onclick: () => detail(x) },
        h("span.ji-top", urgencyPill(x.b.urgency), x.tag === "exploited" ? h("span.pill.ji-exploited", "exploited") : null, h("span.mono", x.id),
          h("span.ji-p", [x.vendor, x.product].filter(Boolean).join(" ") || "Product not named yet"), more.length ? h("span.ji-n", `+${more.length} more`) : null, timeEl(x)),
        h("span.ji-gist", x.b.gist)),
      more.length ? h("details.ji-more", h("summary", `${more.length} more for ${x.b.product}`),
        h("ol", more.slice(0, 12).map((y) => h("li", h("button.ji.sm", { type: "button", onclick: () => detail(y) },
          h("span.ji-top", urgencyPill(y.b.urgency), h("span.mono", y.id), h("span.ji-p", y.b.weak.name), timeEl(y))))))) : null);
  }) : [h("li.muted.small", "Waiting for the live feed.")]);
}
function patchFirst() {
  const score = (c) => (c.ransomware ? 40 : 0) + (isEdge(c) ? 30 : 0) + (c.epss || 0) * 30 + Math.max(0, 30 - (Date.now() - Date.parse(c.date || 0)) / 864e5);
  const top = oneEach(list.filter((c) => c.kev && !c.snapshot).sort((a, b) => score(b) - score(a))).slice(0, 6);
  const box = $("#pfList"); if (!top.length) { box.closest("section").hidden = true; return; }
  put(box, top.map((c) => h("li", h("button.pf-i", { type: "button", onclick: () => detail(c) },
    h("span.mono", c.id), h("b", [c.vendor, c.product].filter(Boolean).join(" ")),
    h("span.muted.small", [c.ransomware ? "ransomware" : "", isEdge(c) ? "edge device" : "", c.epss != null ? `EPSS ${(c.epss * 100).toFixed(c.epss < 0.1 ? 1 : 0)}%` : "", c.date ? `added ${c.date}` : "", c.due ? `due ${c.due}` : ""].filter(Boolean).join(" · "))))));
}
export function show() { render(); }
export function hide() { mark(); const b = $("#menuNew"); if (b) b.hidden = true; }

function match(c) {
  if (query && !`${c.id} ${c.vendor} ${c.product} ${c.title} ${c.desc}`.toLowerCase().includes(query)) return false;
  const stack = profile().stack.map((s) => s.toLowerCase());
  switch (filter) {
    case "week": return c.date && Date.now() - Date.parse(c.date) < 7.5 * 864e5;
    case "kev": return c.kev; case "ran": return c.ransomware; case "crit": return c.sev === "critical"; case "edge": return isEdge(c);
    case "mine": return stack.some((s) => `${c.vendor} ${c.product}`.toLowerCase().includes(s.split(" ")[0]));
    case "watch": return watchlist().includes(c.id);
  }
  return true;
}
function render() {
  const box = $("#menuList"); if (!box) return;
  const by = { heat: (a, b) => b.heat - a.heat, new: (a, b) => (b.date || "").localeCompare(a.date || ""), epss: (a, b) => (b.epss || 0) - (a.epss || 0), cvss: (a, b) => (b.cvss || 0) - (a.cvss || 0) }[sort];
  const items = list.filter(match).sort(by);
  if (!items.length) {
    const msg = filter === "mine" ? (profile().stack.length ? "Nothing matching your stack right now. Enjoy it." : "Tell us what's in your stack (My corner, Profile) and this filter will show only what affects you.")
      : filter === "watch" ? "Star a card to add it to your watchlist." : "Nothing matches that. Try a different search.";
    put(box, h("p.empty", msg)); $("#menuMore").hidden = true; return;
  }
  put(box, items.slice(0, shown).map((c) => card(c, { fresh: fresh.has(c.id) && fresh.size < list.length })));
  $("#menuMore").hidden = items.length <= shown;
  const b = $("#menuNew"); if (b && fresh.size && fresh.size < list.length) { b.hidden = false; b.textContent = fresh.size; }
}
function classicsUI() {
  put($("#menuOld"), classics().slice().sort((a, b) => b.year - a.year).map((c) => h("article.mcard.classic",
    h("div.mc-top", h("span.mono.cid", c.id), h("span.grow"), h("span.pill.p-unk", String(c.year))),
    h("h3", `${c.nick}`), h("p.mc-prod.muted", c.product), h("p.roast", c.roast), h("p.small", c.lesson), h("p.hug", c.hug))));
}
