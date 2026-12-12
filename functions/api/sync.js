export async function onRequestGet({ env }) {
    if (!env.PULSE_KV) {
        return new Response(
            JSON.stringify({ error: "PULSE_KV binding is not configured in Cloudflare Pages." }),
            { status: 500, headers: { "Content-Type": "application/json" } }
        );
    }

    const raw = await env.PULSE_KV.get("workspace_state");
    const data = raw ? JSON.parse(raw) : { customers: [], todos: [], updatedAt: 0 };

    return new Response(JSON.stringify(data), {
        headers: {
            "Content-Type": "application/json",
            "Cache-Control": "no-store"
        }
    });
}

export async function onRequestPost({ request, env }) {
    if (!env.PULSE_KV) {
        return new Response(
            JSON.stringify({ error: "PULSE_KV binding is not configured in Cloudflare Pages." }),
            { status: 500, headers: { "Content-Type": "application/json" } }
        );
    }

    const body = await request.json();
    const payload = {
        customers: Array.isArray(body.customers) ? body.customers : [],
        todos: Array.isArray(body.todos) ? body.todos : [],
        updatedAt: Date.now()
    };

    await env.PULSE_KV.put("workspace_state", JSON.stringify(payload));

    return new Response(JSON.stringify({ ok: true, updatedAt: payload.updatedAt }), {
        headers: {
            "Content-Type": "application/json",
            "Cache-Control": "no-store"
        }
    });
}
