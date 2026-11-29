// Decoy hosts for the honeypot's discovery clock (vpn-test., grafana., staging-api., ci., files-backup.), and the email traps.
// Same trap code and database as the site; see backend/trap.mjs. Any other host name gets a 404.
import { handleTrap, handleEmail, decoyOf } from "../../backend/trap.mjs";

export default {
  async fetch(request, env, ctx) {
    if (!decoyOf(new URL(request.url).hostname)) return new Response("Not found\n", { status: 404, headers: { "Content-Type": "text/plain" } });
    try { return await handleTrap({ request, env, waitUntil: (p) => ctx.waitUntil(p) }); }
    catch { return new Response("Not found\n", { status: 404, headers: { "Content-Type": "text/plain", "Cache-Control": "no-store" } }); }
  },
  // Email traps: Cloudflare Email Routing sends the trap addresses here (SETUP.md). Mail is counted, then dropped.
  async email(message, env, ctx) {
    try { await handleEmail(message, env, (p) => ctx.waitUntil(p)); } catch { /* never bounce */ }
  },
};
