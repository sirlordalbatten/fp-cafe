// GET /api/rdap?q=example.com | 8.8.8.8 | AS13335   Registration lookup (RDAP) for the Toolbox. See backend/rdap.mjs.
import { rdapResponse } from "../../backend/rdap.mjs";

export const onRequestGet = async ({ request, waitUntil }) => {
  try { return await rdapResponse(request, { waitUntil }); }
  catch { return new Response(JSON.stringify({ error: "Lookup failed." }), { status: 500, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } }); }
};
