// Small shared pieces for "happening now" panels fed by /api/live.
import { h, ago } from "./core.js";
import { live, liveAt } from "./live.js";
import { when } from "./data.js";

const KIND = { ransom: "Ransomware claim", c2: "New C2 server", url: "Malware URL", sample: "Malware sample" };
let regions = null;
export function country(cc) {
  if (!cc) return "";
  try { regions = regions || new Intl.DisplayNames(["en"], { type: "region" }); return regions.of(cc) || cc; } catch { return cc; }
}
function text(e) {
  const where = e.cc ? ` in ${country(e.cc)}` : "";
  if (e.k === "ransom") return [h("b", e.g), ` claimed a victim${where}`, e.s ? ` · ${e.s}` : ""];
  if (e.k === "c2") return [h("b", e.g), ` C2 server online${where}`];
  if (e.k === "url") return [h("b", e.g || "Malware"), " download URL", e.x ? [" ", h("code", e.x)] : ""];
  return [h("b", e.g || "Unknown family"), " sample", e.s ? ` (${e.s})` : ""];
}
/** List items for the newest live events of the given kinds. */
export function eventItems(kinds, n = 8) {
  // Repeats (the same gang or family again and again) fold into one line with a count.
  const groups = [];
  for (const e of (live("events") || []).filter((x) => kinds.includes(x.k))) {
    const g = groups.find((x) => x.e.k === e.k && x.e.g && x.e.g === e.g);
    if (g) g.n++; else if (groups.length < n) groups.push({ e, n: 1 });
  }
  return groups.map(({ e, n: count }) => h("li.evi.k-" + e.k, h("span.evk", KIND[e.k]), h("span.evx", text(e), count > 1 ? h("span.evn", ` ×${count}`) : null),
    h("time", { title: new Date(e.t).toLocaleString() }, ago(e.t))));
}
/** Time of the newest live event of these kinds. */
export const newestEvent = (kinds) => (live("events") || []).find((e) => kinds.includes(e.k))?.t || "";
/** When this page last asked the live feed. */
export function liveStamp() {
  return liveAt() ? `checked ${ago(new Date(liveAt()).toISOString())}` : "connecting to the live feed";
}
/** Honest header for a live list: how old its newest item is, and when it was last checked. */
export function freshStamp(newest) {
  if (!newest) return liveStamp();
  const t = Date.parse(newest.length > 10 ? newest : newest + "T23:59:59Z");
  const n = newest.length > 10 ? ago(newest) : when(newest);
  return `${Date.now() - t > 3 * 3600e3 ? "quiet: " : ""}newest ${n} · ${liveStamp()}`;
}
