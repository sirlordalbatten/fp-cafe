// POST /api/csp   Browsers send Content Security Policy and Trusted Types violation reports here.
// Stored as daily counts per rule and blocked source only (see handleCsp in backend/trap.mjs). Always 204.
import { handleCsp } from "../../backend/trap.mjs";

export const onRequestPost = async ({ request, env }) => {
  try { return await handleCsp(request, env); } catch { return new Response(null, { status: 204 }); }
};
