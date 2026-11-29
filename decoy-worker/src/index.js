// Decoy hosts for the honeypot's discovery clock (vpn-test., grafana., staging-api., ci., files-backup.).
// Same trap code and database as the site; see backend/trap.mjs. Any other host name gets a 404.
import { handleTrap, decoyOf } from "../../backend/trap.mjs";

export default {
  async fetch(request, env, ctx) {
    if (!decoyOf(new URL(request.url).hostname)) return new Response("Not found\n", { status: 404, headers: { "Content-Type": "text/plain" } });
    try { return await handleTrap({ request, env, waitUntil: (p) => ctx.waitUntil(p) }); }
    catch { return new Response("Not found\n", { status: 404, headers: { "Content-Type": "text/plain", "Cache-Control": "no-store" } }); }
  },
};
