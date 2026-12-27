import "./theme.css";
import type { EffectRecord } from "@idemseal/core";

type Content = string | Node;
export function el<K extends keyof HTMLElementTagNameMap>(tag: K, cls = "", ...children: Content[]) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  node.append(...children);
  return node;
}

export function svg<K extends keyof SVGElementTagNameMap>(name: K, attrs: Record<string,string | number>) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", name);
  for (const [k, value] of Object.entries(attrs)) node.setAttribute(k, String(value));
  return node;
}

const paths = {
  logo: "M12 1.5 21 6.5V13Q21 19 12 23Q3 19 3 13V6.5ZM7.5 12 11 15.5 17 9M3 7 12 12 21 7",
  shield: "M12 2 21 6V12Q21 18 12 22Q3 18 3 12V6ZM8 12 11 15 16 9",
  split: "M3 4H21V20H3ZM12 4V20M6 12H9M15 12H18M16.5 10.5V13.5",
  branch: "M6 8V16M6 16Q6 12 12 12T18 8M6 2a3 3 0 1 0 .01 0M6 16a3 3 0 1 0 .01 0M18 2a3 3 0 1 0 .01 0",
  finger: "M3 8C6-1 19 0 21 9M3 16C6 10 3 7 11 6C19 5 19 14 17 20M6 19C9 15 6 10 11 10C17 10 13 20 14 22M11 14Q11 18 10 21M21 13 20 17",
  file: "M5 2H14L20 8V22H5ZM14 2V8H20M9 12H16M9 16H14",
  cpu: "M5 5H19V19H5ZM9 9H15V15H9ZM9 2V5M15 2V5M2 9H5M2 15H5M19 9H22M19 15H22M9 19V22M15 19V22",
  bot: "M5 7H19Q21 7 21 10V17Q21 20 18 20H6Q3 20 3 17V10Q3 7 5 7ZM12 7V3H9M8 12V14M16 12V14M1 12V15M23 12V15",
  play: "M6 4 20 12 6 20Z",
  layers: "M2 7 12 2 22 7 12 12ZM2 12 12 17 22 12M2 17 12 22 22 17",
  bolt: "M14 2 4 14H11L10 22 20 10H13Z",
  down: "M6 9 12 15 18 9",
  card: "M2 5H22V19H2ZM2 10H22M6 15H9",
  box: "M12 2 21 7V17L12 22 3 17V7ZM3 7 12 12 21 7M12 12V22M8 5 16.5 9",
  mail: "M2 5H22V19H2ZM2 6 12 13 22 6",
  journal: "M2 12H6L10 3 14 21 18 12H22",
  clock: "M12 2A10 10 0 1 0 12.01 2M12 6V12L16 14",
  lock: "M4 10H20V21H4ZM7 10V7C7 0 17 0 17 7V10M12 14V17",
  key: "M14 13A6 6 0 1 0 11 10L2 19V22H6V19H9V16H11ZM17 7H17.1",
  check: "M5 12 10 17 20 7",
  alert: "M12 3 22 21H2ZM12 9V14M12 17V17.1",
  cross: "M6 6 18 18M6 18 18 6",
  back: "M9 5 3 11 9 17M3 11H14Q21 11 21 19",
  reset: "M3 11A9 9 0 1 1 5 18M3 4V11H10",
  terminal: "M3 5 10 12 3 19M13 19H21",
  db: "M3 6a9 3.5 0 1 0 18 0a9 3.5 0 1 0 -18 0M3 6V18C3 23 21 23 21 18V6M3 12C3 17 21 17 21 12",
  plus: "M12 4V20M4 12H20",
  arrow: "M6 18 18 6M6 6H18V18",
  code: "M7 6 1 12 7 18M17 6 23 12 17 18M14 3 10 21",
  expand: "M3 9V3H9M15 3H21V9M21 15V21H15M9 21H3V15",
};
export type Icon = keyof typeof paths;
export function icon(name: Icon, size = 18) {
  const root = svg("svg", { viewBox: "0 0 24 24", width: size, height: size, fill: name === "play" ? "currentColor" : "none",
    stroke: "currentColor", "stroke-width": 1.8, "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" });
  root.append(svg("path", { d: paths[name] }));
  return root;
}

export const div = (cls: string, ...items: Content[]) => el("div", cls, ...items);
export const span = (cls: string, text: string | number) => el("span", cls, String(text));
export const tag = (text: string, tone = "") => span("tag " + tone, text);
export const json = (obj: unknown) => JSON.stringify(obj, null, 2);
export const errorText = (e: unknown) => e instanceof Error ? e.message : String(e);
export const cash = (cents: number) => (cents / 100).toLocaleString("en-US", { style: "currency", currency: "USD" });
export function tone(state: string) {
  if (/FAILED|BLOCKED|ESCALATED/.test(state)) return "red";
  if (/UNKNOWN|ESCROWED|COMPENSATING/.test(state)) return "amber";
  return /COMMITTED|COMPENSATED|ROLLED_BACK|DEDUP/.test(state) ? "green" : "cyan";
}

export function button(label: string, action: () => void, cls = "", glyph?: Icon) {
  const btn = el("button", cls, label);
  btn.type = "button";
  if (glyph) btn.prepend(icon(glyph, 16));
  btn.addEventListener("click", action);
  return btn;
}

export function select(label: string, choices: [string, string][]) {
  const menu = el("select");
  menu.setAttribute("aria-label", label);
  for (const [id, text] of choices) {
    const opt = el("option", "", text);
    opt.value = id;
    menu.append(opt);
  }
  return menu;
}
export function toggle(label: string) {
  const input = el("input", "switch");
  input.type = "checkbox";
  input.setAttribute("role", "switch");
  return { input, node: el("label", "toggle", input, label) };
}
export function status() {
  const node = div("notice");
  node.setAttribute("role", "status");
  return node;
}
export function report(node: HTMLElement, message: string, color = "") {
  node.className = "notice " + color;
  node.textContent = message;
}
export function heading(name: string, description: string, ...actions: Content[]) {
  return div("heading", div("", el("h1", "", name), el("p", "", description)), ...actions);
}
export function brand(app: string, ...tools: Content[]) {
  return el("header", "", div("wrap top", div("brand", icon("logo", 32), el("strong", "", "IdemSeal"),
    span("slash", "/"), span("app-name", app)), div("tools", ...tools)));
}
export function panel(title: string, glyph: Icon, body: HTMLElement, ...extra: Content[]) {
  return el("section", "panel", div("panel-head", el("h2", "", icon(glyph), title), ...extra), body);
}
export function details(label: string, data: unknown) {
  return el("details", "", el("summary", "mono", label), el("pre", "", json(data)));
}

export function metrics(values: [string, string | number, string?][]) {
  return div("metrics", ...values.map(([label, value, color]) =>
    div("metric", span("sub", label), el("strong", color ?? "", String(value)))));
}

export function table(headers: string[], rows: Content[][], empty: string) {
  if (!rows.length) return div("empty", empty);
  const head = el("tr", "", ...headers.map(h => el("th", "", h)));
  const body = el("tbody", "", ...rows.map(row => el("tr", "", ...row.map(cell => el("td", "", cell)))));
  return div("scroll", el("table", "", el("thead", "", head), body));
}

export function ledger(effects: EffectRecord[]) {
  return table(["Provider operation", "Effect key", "State", "Epoch", "Replays", "Reference"],
    effects.map(e => [
      details(e.provider + "." + e.operation, e), span("dim", e.effectKey.slice(0, 14)),
      tag(e.state, tone(e.state)), String(e.leaseEpoch), String(e.dedupReplayCount), e.providerRefId ?? "—",
    ]), "No effects recorded yet.");
}
