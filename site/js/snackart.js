// Pictures for the café shop's snacks, built with DOM calls (no markup strings).
const NS = "http://www.w3.org/2000/svg";
const el = (tag, a = {}) => { const e = document.createElementNS(NS, tag); for (const [k, v] of Object.entries(a)) e.setAttribute(k, v); return e; };
const ART = {
  coffee: () => [el("path", { d: "M14 26h28v10a12 12 0 0 1-12 12h-4a12 12 0 0 1-12-12z", fill: "#F4F7FB" }), el("path", { d: "M42 29h3a5 5 0 0 1 0 10h-3", fill: "none", stroke: "#F4F7FB", "stroke-width": 3 }),
    el("ellipse", { cx: 28, cy: 26.5, rx: 14, ry: 3, fill: "#6B4226" }), el("path", { d: "M10 52h36", stroke: "#8C95B2", "stroke-width": 3, "stroke-linecap": "round" }),
    el("path", { d: "M22 21c-2-3 2-5 0-8M29 21c-2-3 2-5 0-8M36 21c-2-3 2-5 0-8", fill: "none", stroke: "#AEB8D6", "stroke-width": 2, "stroke-linecap": "round", class: "steam" })],
  onigiri: () => [el("path", { d: "M28 10c4 0 20 26 20 32 0 5-4 8-9 8H17c-5 0-9-3-9-8 0-6 16-32 20-32z", fill: "#F4F7FB" }),
    el("rect", { x: 18, y: 36, width: 20, height: 14, rx: 2, fill: "#1E3A2F" }), el("path", { d: "M20 40h16", stroke: "#2E5A48", "stroke-width": 1.5 }),
    el("circle", { cx: 22, cy: 24, r: 1.2, fill: "#C9D2EA" }), el("circle", { cx: 33, cy: 28, r: 1.2, fill: "#C9D2EA" })],
  donut: () => [el("circle", { cx: 28, cy: 30, r: 18, fill: "#C98A4B" }), el("path", { d: "M12 29c0-9 7-16 16-16s16 7 16 16c-2 4-5 2-7 4s-4 5-9 4-6-4-9-3-6 0-7-5z", fill: "#FF8FB1" }),
    el("circle", { cx: 28, cy: 30, r: 6, fill: "#0D1530" }),
    ...[[18, 22, "#7CF0D6"], [34, 19, "#FFC870"], [39, 27, "#F4F7FB"], [21, 33, "#C3A8FF"], [30, 21, "#F4F7FB"]].map(([x, y, c]) => el("path", { d: `M${x} ${y}l2.4 -1.4`, stroke: c, "stroke-width": 1.8, "stroke-linecap": "round" }))],
};
export function snackArt(id) {
  const svg = el("svg", { viewBox: "0 0 56 60", "aria-hidden": "true", focusable: "false", class: "snackart" });
  for (const k of (ART[id] || ART.coffee)()) svg.append(k);
  return svg;
}
