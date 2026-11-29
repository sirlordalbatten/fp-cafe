// Little pictures for SOC tycoon: people for the people (each one looks different), and plain symbols
// for the tools. Built with DOM calls only (no markup strings), so they work under the strict CSP.
const NS = "http://www.w3.org/2000/svg";
function el(tag, attrs = {}, kids = []) {
  const e = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  for (const k of kids) e.append(k);
  return e;
}
const SKIN = ["#F2CBA8", "#E0AC84", "#C68B62", "#9C6644", "#6E4630", "#F5D6C0"];
const HAIR = ["#1D1A1A", "#3B2A20", "#6B4A2E", "#A3753F", "#C9C2B8", "#2B2440"];
const SHIRT_L1 = ["#2BB59A", "#3E7CB1", "#5C6BC0", "#2E8B7A", "#4A90A4"];
const SHIRT_HUNT = ["#2F3B5C", "#3A3F4B", "#2E4A5A", "#3B3550"];
const HAIR_HUNT = ["#1D1A1A", "#3B2A20", "#6B4A2E", "#A3753F", "#8E8E8E"];

function laptop() {
  return [el("rect", { x: 8.5, y: 25, width: 15, height: 7, rx: 1.2, fill: "#1E2A4C" }), el("rect", { x: 10, y: 26.3, width: 12, height: 1.4, rx: .7, fill: "#5CE1C6", class: "ta-glow" })];
}
function hair(style, color) {
  switch (style) {
    case 0: return [el("path", { d: "M10.2 12.5C9.6 5.6 22.4 5.6 21.8 12.5C20.8 9.6 18.6 8.4 16 8.4S11.2 9.6 10.2 12.5Z", fill: color })];
    case 1: return [el("circle", { cx: 16, cy: 4.6, r: 2.7, fill: color }), el("path", { d: "M10.2 12.5C9.6 5.6 22.4 5.6 21.8 12.5C20.8 9.6 18.6 8.4 16 8.4S11.2 9.6 10.2 12.5Z", fill: color })];
    case 2: return [el("path", { d: "M9.8 13C9.2 4.8 22.8 4.8 22.2 13L22.8 20.5L20.3 19.6L20.8 11.4C19.2 9.4 12.8 9.4 11.2 11.4L11.7 19.6L9.2 20.5Z", fill: color })];
    case 3: return [el("path", { d: "M10.4 11.2C10.8 6.6 21.2 6.6 21.6 11.2C19.8 9.6 12.2 9.6 10.4 11.2Z", fill: color, opacity: ".85" })];
    default: return [el("path", { d: "M10 12C9.4 6 13 5 16 5.4C19.6 5 22.8 6.6 22 12.2C21.2 10.2 20.4 9.6 19 9.2C17 10.6 13 10.4 10 12Z", fill: color })];
  }
}
function person(kind, seed) {
  const r = (n) => Math.abs((seed * 2654435761 + n * 40503) | 0) % 1000;
  const skin = SKIN[r(1) % SKIN.length]; const hc = HAIR[r(2) % HAIR.length];
  const kids = [];
  const glasses = () => el("g", { fill: "none", stroke: "#0B1124", "stroke-width": 1.1 }, [el("circle", { cx: 13.6, cy: 12.8, r: 1.7 }), el("circle", { cx: 18.4, cy: 12.8, r: 1.7 }), el("path", { d: "M15.3 12.8h1.4" })]);
  const eyes = () => el("g", { fill: "#0B1124" }, [el("circle", { cx: 14, cy: 12.8, r: .75 }), el("circle", { cx: 18, cy: 12.8, r: .75 })]);
  const beard = (full) => el("path", { d: full ? "M10.8 13.6C11 18.8 13.4 19.6 16 19.6S21 18.8 21.2 13.6C20.2 16 18.6 16.6 16 16.6S11.8 16 10.8 13.6Z" : "M11.6 15.2C12.4 18.4 14 19 16 19S19.6 18.4 20.4 15.2C19.2 16.6 17.8 17 16 17S12.8 16.6 11.6 15.2Z", fill: hc, opacity: full ? "1" : ".55" });
  if (kind === "hunter") {
    // Short men's cuts with ears showing (no hoods, caps or long hair), natural hair colours, dark jackets.
    // Four looks: crew cut with glasses and beard, side part, buzz cut with beard, side part with glasses.
    const coat = SHIRT_HUNT[r(3) % SHIRT_HUNT.length]; const look = r(5) % 4;
    const hcol = HAIR_HUNT[r(2) % HAIR_HUNT.length];
    const crew = el("path", { d: "M10.4 11.6C10.1 6.8 12.6 5.4 16 5.4S21.9 6.8 21.6 11.6C20.8 9.2 18.9 8.5 16 8.5S11.2 9.2 10.4 11.6Z", fill: hcol });
    const side = el("path", { d: "M10.3 12C9.9 6.4 13.3 5 16.6 5.2C20.1 5.4 22.3 7.3 21.7 11.6C21.1 9.5 19.7 8.5 17.6 8.3L13.6 8.7C12 9.1 10.9 10.3 10.3 12Z", fill: hcol });
    const buzz = el("path", { d: "M10.6 11C11 6.7 21 6.7 21.4 11C19.6 9.2 12.4 9.2 10.6 11Z", fill: hcol, opacity: ".8" });
    const fullBeard = el("path", { d: "M10.9 13.8C11.1 18.9 13.5 19.7 16 19.7S20.9 18.9 21.1 13.8C20.2 16.2 18.6 16.9 16 16.9S11.8 16.2 10.9 13.8Z", fill: hcol });
    kids.push(el("path", { d: "M5.5 32C5.5 24.5 10 21.2 16 21.2S26.5 24.5 26.5 32Z", fill: coat }));
    kids.push(el("path", { d: "M12.4 21.8L16 26.5L19.6 21.8L18 21.3L16 23.8L14 21.3Z", fill: "#D9DEEA", opacity: ".85" }));        // shirt collar
    kids.push(el("path", { d: "M11.2 22.4L14.6 27.6M20.8 22.4L17.4 27.6", stroke: "#0B1124", "stroke-width": .8, opacity: ".45" })); // jacket lapels
    kids.push(el("rect", { x: 14, y: 17, width: 4, height: 5, fill: skin }));
    kids.push(el("ellipse", { cx: 10.6, cy: 13.2, rx: 1.1, ry: 1.6, fill: skin }), el("ellipse", { cx: 21.4, cy: 13.2, rx: 1.1, ry: 1.6, fill: skin }));   // ears
    kids.push(el("ellipse", { cx: 16, cy: 12.6, rx: 5.4, ry: 6, fill: skin }));
    if (look === 0) kids.push(crew, fullBeard, glasses());
    if (look === 1) kids.push(side, eyes());
    if (look === 2) kids.push(buzz, fullBeard, eyes());
    if (look === 3) kids.push(side, glasses());
    kids.push(el("path", { d: "M14.6 16.4h2.8", stroke: "#0B1124", "stroke-width": .9, "stroke-linecap": "round", opacity: ".5" }));
  } else {
    const shirt = SHIRT_L1[r(3) % SHIRT_L1.length];
    kids.push(el("path", { d: "M5.5 32C5.5 24.5 10 21.2 16 21.2S26.5 24.5 26.5 32Z", fill: shirt }));
    kids.push(el("path", { d: "M13.2 21.6L16 25L18.8 21.6", fill: "none", stroke: "#0B1124", "stroke-width": .9, opacity: ".35" }));
    kids.push(el("rect", { x: 14, y: 17, width: 4, height: 5, fill: skin }));
    kids.push(el("ellipse", { cx: 16, cy: 12.4, rx: 5.6, ry: 6.2, fill: skin }));
    const style = r(4) % 5 === 3 ? 0 : r(4) % 5;
    if ((style === 0 || style === 4) && r(6) % 2) kids.push(beard(r(7) % 2 === 0));
    kids.push(...hair(style, hc), eyes());
    kids.push(el("path", { d: "M9.4 12.4A6.6 6.6 0 0 1 22.6 12.4", fill: "none", stroke: "#1B2236", "stroke-width": 1.5 }));   // headset
    kids.push(el("rect", { x: 8.3, y: 11, width: 2.6, height: 4, rx: 1.2, fill: "#1B2236" }), el("rect", { x: 21.1, y: 11, width: 2.6, height: 4, rx: 1.2, fill: "#1B2236" }));
    kids.push(el("path", { d: "M9.8 15C10.4 17.6 12 18.4 14 18.2", fill: "none", stroke: "#1B2236", "stroke-width": 1, "stroke-linecap": "round" }));
  }
  kids.push(...laptop());
  return kids;
}
const SYMBOLS = {
  rule: () => [el("path", { d: "M16 3L26 7V15C26 22 21.6 27 16 29C10.4 27 6 22 6 15V7Z", fill: "#3A2E10", stroke: "#FFB547", "stroke-width": 1.8, "stroke-linejoin": "round" }),
    el("path", { d: "M11 16L14.6 19.6L21 12.8", fill: "none", stroke: "#FFB547", "stroke-width": 2.2, "stroke-linecap": "round", "stroke-linejoin": "round" })],
  soar: () => [el("path", { d: "M8 9H16V23H24", fill: "none", stroke: "#8C95B2", "stroke-width": 1.8 }), el("path", { d: "M16 16H24", fill: "none", stroke: "#8C95B2", "stroke-width": 1.8 }),
    el("circle", { cx: 8, cy: 9, r: 4, fill: "#C3A8FF" }), el("circle", { cx: 24, cy: 16, r: 3.4, fill: "#5CE1C6" }), el("circle", { cx: 24, cy: 23, r: 3.4, fill: "#5CE1C6" }),
    el("path", { d: "M6.6 7V11L10 9Z", fill: "#0B1124" })],
  ti: () => [   // threat intel: a graph of linked indicators, one flagged, under a magnifying glass
    el("path", { d: "M6 8L13 6M6 8L9 17M13 6L19 12M9 17L19 12M9 17L5 24", fill: "none", stroke: "#5A6485", "stroke-width": 1.3 }),
    el("circle", { cx: 6, cy: 8, r: 2.3, fill: "#7FB2FF" }), el("circle", { cx: 13, cy: 6, r: 2.3, fill: "#7FB2FF" }), el("circle", { cx: 9, cy: 17, r: 2.3, fill: "#7FB2FF" }),
    el("circle", { cx: 5, cy: 24, r: 2, fill: "#7FB2FF" }),
    el("circle", { cx: 19, cy: 12, r: 3, fill: "#FF6B6B", stroke: "#3A1424", "stroke-width": 1 }),
    el("circle", { cx: 19, cy: 12, r: 6.4, fill: "none", stroke: "#FFC870", "stroke-width": 2 }),
    el("path", { d: "M23.6 16.6L28.5 21.5", stroke: "#FFC870", "stroke-width": 3, "stroke-linecap": "round" })],
  ai: () => [el("rect", { x: 8, y: 8, width: 16, height: 16, rx: 3, fill: "#1E2A4C", stroke: "#7CF0D6", "stroke-width": 1.6 }),
    el("g", { stroke: "#7CF0D6", "stroke-width": 1.4, "stroke-linecap": "round" }, [12, 16, 20].flatMap((x) => [el("path", { d: `M${x} 4.5V8M${x} 24V27.5M4.5 ${x}H8M24 ${x}H27.5` })])),
    el("path", { d: "M16 11.5L17.3 14.7L20.5 16L17.3 17.3L16 20.5L14.7 17.3L11.5 16L14.7 14.7Z", fill: "#C3A8FF" })],
  mssp: () => [el("circle", { cx: 16, cy: 16, r: 10.5, fill: "#13213F", stroke: "#7FB2FF", "stroke-width": 1.5 }),
    el("path", { d: "M5.5 16H26.5M16 5.5C12.4 9 12.4 23 16 26.5M16 5.5C19.6 9 19.6 23 16 26.5", fill: "none", stroke: "#7FB2FF", "stroke-width": 1.1, opacity: ".8" }),
    el("circle", { cx: 23.5, cy: 8.5, r: 3, fill: "#FFB547" }), el("path", { d: "M22.4 8.5L23.2 9.3L24.8 7.7", fill: "none", stroke: "#0B1124", "stroke-width": 1, "stroke-linecap": "round" })],
};
/** Picture for one tycoon unit. `seed` makes each hired person look different. */
export function unitArt(id, seed = 0) {
  const kids = id === "l1" || id === "hunter" ? person(id, seed + (id === "hunter" ? 7 : 0)) : (SYMBOLS[id] || SYMBOLS.rule)();
  return el("svg", { viewBox: "0 0 32 32", class: "tyart ta-" + id, "aria-hidden": "true", focusable: "false" }, kids);
}
