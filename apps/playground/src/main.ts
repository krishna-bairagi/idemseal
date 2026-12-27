import { brand, button, div, el, icon, span, type Icon } from "../../shared/src/ui.ts";
import { arena } from "./arena.ts";
import { auditor } from "./auditor.ts";
import { lab } from "./lab.ts";
import { consoleTab } from "./saga.ts";
import { BrowserLedger } from "./session.ts";
import { webhookTab } from "./webhooks.ts";

document.addEventListener("DOMContentLoaded", () => {
  const ledger = new BrowserLedger();
  const audit = auditor(ledger);
  const tabs: [Icon, string, HTMLElement][] = [
    ["split", "Chaos Arena", arena(ledger)], ["branch", "Saga & Escrow", consoleTab(ledger)],
    ["key", "Webhooks & 429 (v0.3)", webhookTab()],
    ["finger", "WYSIWYS Tamper Lab", lab(ledger)], ["file", "Receipts & Auditor", audit.node],
  ];
  const nav = div("wrap tabs");
  nav.setAttribute("role", "tablist");
  nav.setAttribute("aria-label", "Playground tools");
  const main = el("main", "wrap");
  const buttons = tabs.map(([glyph,label,body],i) => {
    const tab = button(label, () => activate(i), "tab", glyph);
    tab.id = "tab-" + i;
    body.id = "panel-" + i;
    body.setAttribute("role", "tabpanel");
    body.setAttribute("aria-labelledby", tab.id);
    tab.setAttribute("role", "tab");
    tab.setAttribute("aria-controls", body.id);
    tab.addEventListener("keydown", e => {
      const next = ({ Home:0, End:tabs.length-1, ArrowLeft:(i+tabs.length-1)%tabs.length, ArrowRight:(i+1)%tabs.length } as Record<string,number>)[e.key];
      if (next !== undefined) {
        e.preventDefault();
        activate(next);
        buttons[next]!.focus();
      }
    });
    nav.append(tab);
    main.append(body);
    return tab;
  });
  function activate(active: number) {
    audit.update();
    buttons.forEach((tab, i) => {
      tab.setAttribute("aria-selected", String(active === i));
      tab.tabIndex = active === i ? 0 : -1;
      tabs[i]![2].hidden = active !== i;
    });
  }
  activate(0);
  const source = el("a", "row source", "GitHub", icon("arrow", 14));
  source.href = "https://github.com/krishna-bairagi/idemseal";
  source.target = "_blank";
  source.rel = "noopener noreferrer";
  const online = !!globalThis.crypto?.subtle;
  const header = brand("Playground", div("live " + (online ? "green" : "red"), online ? "Engine online" : "Crypto unavailable"),
    div("row runtime mono", icon("cpu", 15), "Browser runtime"), source);
  const footer = el("footer", "wrap", div("sub row", icon("shield",16), "Honest Distributed-Systems Guarantees"),
    div("guarantees", ...[
      "Deterministic JCS business tuples with zero fuzzy deduplication.",
      "Local fencing CAS plus provider Idempotency-Key where supported.",
      "A 504 locks UNKNOWN_AMBIGUOUS until provider read-back.",
      "Deferred escrow holds messages until commit. Delivery is irreversible.",
    ].map(text => el("p", "", text))));
  document.body.replaceChildren(header, el("nav","",nav), main,footer);
});
