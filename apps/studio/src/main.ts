import { brand, button, div, el, errorText, heading, icon, report, span, status } from "../../shared/src/ui.ts";
import { Connection, takeToken } from "./connection.ts";
import { Dashboard } from "./dashboard.ts";

// This external script runs in the head, before stylesheet requests or body rendering.
let initial = takeToken();
document.addEventListener("DOMContentLoaded", () => {
  const indicator = div("live dim", "Locked");
  const header = brand("Studio", div("row mono endpoint", icon("db", 15), location.host), indicator);
  const token = el("input");
  token.type = "password";
  token.spellcheck = false;
  token.autocomplete = "off";
  token.placeholder = "Paste Bearer token from the Studio terminal";
  token.setAttribute("aria-label", "Bearer token");
  const info = status(), outlet = div("");
  const unlock = button("Unlock Studio", connect, "primary", "key");
  const bar = div("panel unlock", div("symbol", icon("lock", 24)),
    div("label", el("h2", "", "Operator access"), span("muted", "Token stays in memory")), token, unlock);
  const intro = heading("Local Live Studio", "Inspect the local effect ledger and manage settlement, escrow and recovery.");
  const main = el("main", "wrap stack", intro, bar, info, outlet);
  const instructions = div("welcome", div("welcome-icon", icon("shield", 42)), el("h2", "", "Ledger locked"),
    el("p", "muted", "Use the Bearer token printed by the daemon on this machine."),
    el("code","","bun run packages/cli/src/index.ts studio"));
  document.body.replaceChildren(header, main);
  let dashboard: Dashboard | undefined;

  function disconnect(message = "") {
    dashboard?.close();
    dashboard = undefined;
    indicator.className = "live dim";
    indicator.textContent = "Locked";
    outlet.replaceChildren(instructions);
    bar.hidden = false;
    token.disabled = unlock.disabled = false;
    token.value = "";
    report(info, message, "red");
  }
  async function connect() {
    if (dashboard) return;
    const value = (initial || token.value).trim().replace(/^Bearer\s+/i, "");
    initial = token.value = "";
    if (!value) {
      report(info, "Enter your Studio Bearer token.", "amber");
      token.focus();
      return;
    }
    const connection = new Connection(value, () => disconnect("Access denied. Check the token in the Studio terminal."));
    const screen = new Dashboard(connection, () => disconnect(), indicator);
    dashboard = screen;
    token.disabled = unlock.disabled = true;
    report(info, "Opening the local ledger…", "cyan");
    try {
      await screen.start();
      if (connection.closed) return;
      outlet.replaceChildren(screen.root);
      report(info, "");
      bar.hidden = true;
    } catch (e) {
      if (!connection.closed) disconnect("Could not open Studio. " + errorText(e));
    }
  }
  token.addEventListener("keydown", e => { if (e.key === "Enter") void connect(); });
  window.addEventListener("pagehide", () => disconnect());
  disconnect();
  if (initial) void connect();
});
