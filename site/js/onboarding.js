// First-visit setup. Everything stays in this browser.
import { h, modal, toast, store, setHTML } from "./core.js";
import { profile, saveProfile, earn } from "./state.js";
import { mascot } from "./art.js";
import { ROLES, SIEMS, VENDORS, BUDDIES } from "./content/legacy.js";
import { sfx } from "./audio.js";

export function openOnboarding() {
  const p = profile();
  const choice = (opts, cur, multi = false) => {
    const sel = new Set(multi ? cur : [cur]);
    const wrap = h("div.opt", { role: multi ? "group" : "radiogroup" });
    for (const o of opts) {
      const b = h("button" + (sel.has(o) ? ".on" : ""), { type: "button", "aria-pressed": String(sel.has(o)) }, o);
      b.addEventListener("click", () => {
        if (multi) { sel.has(o) ? sel.delete(o) : sel.add(o); } else { sel.clear(); sel.add(o); }
        [...wrap.children].forEach((x) => { const on = sel.has(x.textContent); x.classList.toggle("on", on); x.setAttribute("aria-pressed", String(on)); });
      });
      wrap.append(b);
    }
    wrap.value = () => (multi ? [...sel] : [...sel][0]);
    return wrap;
  };
  const name = h("input", { type: "text", maxlength: "24", placeholder: "A nickname, not your real username", value: p.name, id: "oName", autocomplete: "off" });
  // The vendor list is long, so it gets a quick filter and a running count.
  const stackN = h("p.muted.small.stack-n");
  const stackFind = h("input.stack-find", { type: "search", placeholder: "Filter, e.g. fort, cisco, qnap", "aria-label": "Filter vendors", autocomplete: "off" });
  const role = choice(ROLES, p.role), siem = choice(SIEMS, p.siem), stack = choice(VENDORS, p.stack, true), humor = choice(["dry", "chaotic", "gentle"], p.humor);
  stack.classList.add("stack-opt");
  const showN = () => { const n = stack.value().length; stackN.textContent = n ? `${n} selected` : "None selected yet"; };
  stack.addEventListener("click", () => setTimeout(showN, 0)); showN();
  stackFind.addEventListener("input", () => { const q = stackFind.value.trim().toLowerCase(); [...stack.children].forEach((b) => { b.hidden = !!q && !b.textContent.toLowerCase().includes(q); }); });
  let buddy = p.buddy;
  const buddies = h("div.opt.buddies");
  for (const [k, b] of Object.entries(BUDDIES)) {
    const btn = h("button" + (k === buddy ? ".on" : ""), { type: "button", title: b.d, "aria-pressed": String(k === buddy) });
    const art = h("span.bart"); setHTML(art, mascot(k, "", "ok", false));
    btn.append(art, h("b", b.n), h("span.bd", b.d));
    btn.addEventListener("click", () => { buddy = k; [...buddies.children].forEach((x) => { x.classList.toggle("on", x === btn); x.setAttribute("aria-pressed", String(x === btn)); }); sfx("pop"); });
    buddies.append(btn);
  }
  const close = modal([
    h("h2", "Welcome to FP Café"),
    h("p.muted", "A few questions so your shift partner, digest and detections fit you. Stored only in this browser. You can skip."),
    h("div.field", h("label.l", { for: "oName" }, "What should we call you?"), name),
    h("div.field", h("span.l", "Your role"), role), h("div.field", h("span.l", "Your SIEM"), siem),
    h("div.field", h("span.l", "What's in your stack? Pick any. The CVE menu can filter to just these."), stackFind, stack, stackN),
    h("div.field", h("span.l", "Humour"), humor), h("div.field", h("span.l", "Pick your shift partner"), buddies),
    h("div.row", h("button.btn.primary", { onclick: () => {
      const first = !p.onboarded;
      saveProfile({ name: name.value.replace(/[<>]/g, "").trim().slice(0, 24), role: role.value(), siem: siem.value(), stack: stack.value(), humor: humor.value(), buddy, onboarded: true });
      if (first) { earn(20, "welcome"); toast("Welcome in. Here are 20 beans for the coffee machine."); }
      close();
    } }, "Take a seat"), h("button.btn.ghost", { onclick: () => { saveProfile({ onboarded: true }); close(); } }, "Skip for now")),
  ], { label: "Welcome", wide: true });
}

/** The six analysts as a picker. onPick(key) is called on selection. */
export function partnerPicker(cur, onPick) {
  const wrap = h("div.opt.buddies.team", { role: "radiogroup", "aria-label": "Shift partner" });
  for (const [k, b] of Object.entries(BUDDIES)) {
    const art = h("span.bart.mascot"); setHTML(art, mascot(k, "", "ok", false));
    const btn = h("button" + (k === cur ? ".on" : ""), { type: "button", role: "radio", "aria-checked": String(k === cur) }, art, h("b", b.n), h("span.bd", b.d));
    btn.addEventListener("click", () => { [...wrap.children].forEach((x) => { x.classList.toggle("on", x === btn); x.setAttribute("aria-checked", String(x === btn)); }); sfx("pop"); onPick(k); });
    wrap.append(btn);
  }
  return wrap;
}
/** Shown once to people who set up before the analysts arrived. */
export function meetTheTeam() {
  const p = profile(); let pick = BUDDIES[p.buddy] ? p.buddy : "sunny";
  let close = () => {};
  close = modal([h("h2", "Meet the team"), h("p.muted", "Pick who sits next to you this shift. You can switch any time in My corner."),
    partnerPicker(pick, (k) => { pick = k; }),
    h("div.row", h("button.btn.primary", { type: "button", onclick: () => { saveProfile({ buddy: pick }); store.set("teamSeen", true); close(); toast(`${BUDDIES[pick].n} is on shift with you.`); } }, "Start the shift"))], { label: "Meet the team", wide: true });
  store.set("teamSeen", true);
}
