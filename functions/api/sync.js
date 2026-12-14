import { getAuthenticatedUser } from "./auth.js";

function jsonResponse(payload, status = 200) {
    return new Response(JSON.stringify(payload), {
        status,
        headers: {
            "Content-Type": "application/json",
            "Cache-Control": "no-store"
        }
    });
}

export async function onRequestGet({ request, env }) {
    if (!env.PULSE_KV) {
        return jsonResponse({ error: "PULSE_KV binding is not configured in Cloudflare Pages." }, 500);
    }

    const user = await getAuthenticatedUser(request, env);
    if (!user) {
        return jsonResponse({ error: "Unauthorized" }, 401);
    }

    const raw = await env.PULSE_KV.get("workspace_state");
    const data = raw ? JSON.parse(raw) : { customers: [], todos: [], updatedAt: 0 };

    return jsonResponse(data);
}

export async function onRequestPost({ request, env }) {
    if (!env.PULSE_KV) {
        return jsonResponse({ error: "PULSE_KV binding is not configured in Cloudflare Pages." }, 500);
    }

    const user = await getAuthenticatedUser(request, env);
    if (!user) {
        return jsonResponse({ error: "Unauthorized" }, 401);
    }

    const body = await request.json();
    const payload = {
        customers: Array.isArray(body.customers) ? body.customers : [],
        todos: Array.isArray(body.todos) ? body.todos : [],
        updatedAt: Date.now(),
        updatedBy: user.displayName
    };

    await env.PULSE_KV.put("workspace_state", JSON.stringify(payload));

    return jsonResponse({ ok: true, updatedAt: payload.updatedAt });
}
