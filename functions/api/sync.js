import { getAuthenticatedUser, getUsers } from "./auth.js";

function jsonResponse(payload, status = 200) {
    return new Response(JSON.stringify(payload), {
        status,
        headers: {
            "Content-Type": "application/json",
            "Cache-Control": "no-store"
        }
    });
}

function isUserMessage(msg, user) {
    if (!msg || !user) return false;
    if (msg.senderId && msg.senderId === user.id) return true;
    const msgSender = String(msg.senderName || "").trim().toLowerCase();
    const userDisplay = String(user.displayName || "").trim().toLowerCase();
    return Boolean(msgSender && userDisplay && msgSender === userDisplay);
}

export async function onRequestGet({ request, env }) {
    if (!env.PULSE_KV) {
        return jsonResponse({ error: "PULSE_KV binding is not configured in Cloudflare Pages." }, 500);
    }

    const user = await getAuthenticatedUser(request, env);
    if (!user) {
        return jsonResponse({ error: "Unauthorized" }, 401);
    }

    const [raw, users] = await Promise.all([
        env.PULSE_KV.get("workspace_state"),
        getUsers(env)
    ]);

    const parsed = raw ? JSON.parse(raw) : {};
    const directoryUsers = users.map((u) => ({
        id: u.id,
        username: u.username,
        displayName: u.displayName,
        role: u.role
    }));

    const allPattyMessages = Array.isArray(parsed.pattyMessages) ? parsed.pattyMessages : [];
    const visiblePattyMessages = user.role === "admin"
        ? allPattyMessages
        : allPattyMessages.filter((m) => isUserMessage(m, user));

    return jsonResponse({
        customers: Array.isArray(parsed.customers) ? parsed.customers : [],
        todos: Array.isArray(parsed.todos) ? parsed.todos : [],
        pattyTasks: Array.isArray(parsed.pattyTasks) ? parsed.pattyTasks : [],
        pattyMessages: visiblePattyMessages,
        directoryUsers,
        updatedAt: Number(parsed.updatedAt || 0)
    });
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
    const incomingMessages = Array.isArray(body.pattyMessages) ? body.pattyMessages : [];

    let mergedPattyMessages = incomingMessages;

    // Non-admin users can only create/update their own messages; preserve everyone else's inbox messages in KV
    if (user.role !== "admin") {
        const existingRaw = await env.PULSE_KV.get("workspace_state");
        const existingParsed = existingRaw ? JSON.parse(existingRaw) : {};
        const existingMessages = Array.isArray(existingParsed.pattyMessages)
            ? existingParsed.pattyMessages
            : [];

        const otherUsersMessages = existingMessages.filter((m) => !isUserMessage(m, user));
        const ownMessages = incomingMessages.filter((m) => isUserMessage(m, user));
        mergedPattyMessages = [...ownMessages, ...otherUsersMessages];
    }

    const payload = {
        customers: Array.isArray(body.customers) ? body.customers : [],
        todos: Array.isArray(body.todos) ? body.todos : [],
        pattyTasks: Array.isArray(body.pattyTasks) ? body.pattyTasks : [],
        pattyMessages: mergedPattyMessages,
        updatedAt: Date.now(),
        updatedBy: user.displayName
    };

    await env.PULSE_KV.put("workspace_state", JSON.stringify(payload));

    return jsonResponse({ ok: true, updatedAt: payload.updatedAt });
}
