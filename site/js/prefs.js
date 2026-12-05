// Site preferences, kept in this browser only. My corner has the controls; this module applies them.
import { store, emit } from "./core.js";

export const PREF_DEFAULTS = { calm: false, big: false, liveOn: true, pagerOn: true, buddyOn: true, home: "lounge", trapDays: 7, clock: "local" };
export const HOMES = [["lounge", "Lounge"], ["menu", "CVE menu"], ["brew", "Morning brew"], ["toolbox", "Toolbox"], ["trap", "Honeypot"], ["desk", "The desk"], ["detect", "Detection lab"]];
export const pref = (k) => { const v = store.get("pref_" + k, undefined); return v === undefined ? PREF_DEFAULTS[k] : v; };
export function setPref(k, v) { store.set("pref_" + k, v); applyPrefs(); emit("prefs", k); }
/** Turns preferences into classes on <html> and <body>, which the CSS reads. */
export function applyPrefs() {
  const r = document.documentElement;
  r.classList.toggle("calm", !!pref("calm"));
  r.classList.toggle("big", !!pref("big"));
  document.body.classList.toggle("no-pager", !pref("pagerOn"));
  document.body.classList.toggle("no-buddy", !pref("buddyOn"));
}
