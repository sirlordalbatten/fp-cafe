// Honeypot routes. Only the decoy paths listed in site/_routes.json reach this function; every other
// path is served as a static file without running any code. See backend/trap.mjs.
import { handleTrap } from "../backend/trap.mjs";

export const onRequest = (ctx) => handleTrap(ctx).catch(() => new Response("Not found\n", { status: 404, headers: { "Content-Type": "text/plain", "Cache-Control": "no-store" } }));
