// GET /api/trap   Aggregated honeypot numbers for the Honeypot tab (no IPs, nothing raw). See backend/trap.mjs.
import { guard } from "../../backend/core.mjs";
import { statsResponse } from "../../backend/trap.mjs";

export const onRequestGet = ({ request, env, waitUntil }) => guard(() => statsResponse(env, { waitUntil }, request.url), request, env);
