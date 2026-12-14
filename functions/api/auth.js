const COOKIE_NAME = "cp_session";
const SESSION_TTL_SECONDS = 60 * 60 * 24 * 14; // 14 days
const PBKDF2_ITERATIONS = 100000; // Cloudflare Workers Web Crypto max supported iterations

function jsonResponse(payload, status = 200, extraHeaders = {}) {
    return new Response(JSON.stringify(payload), {
        status,
        headers: {
            "Content-Type": "application/json",
            "Cache-Control": "no-store",
            ...extraHeaders
        }
    });
}

function bytesToHex(bytes) {
    return Array.from(new Uint8Array(bytes))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
}

function hexToBytes(hex) {
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) {
        out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
}

async function hashPassword(password, saltHex) {
    const enc = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey(
        "raw",
        enc.encode(password),
        "PBKDF2",
        false,
        ["deriveBits"]
    );
    const derivedBits = await crypto.subtle.deriveBits(
        {
            name: "PBKDF2",
            salt: hexToBytes(saltHex),
            iterations: PBKDF2_ITERATIONS,
            hash: "SHA-256"
        },
        keyMaterial,
        256
    );
    return bytesToHex(derivedBits);
}

async function getOrCreateSecret(env) {
    if (env.SESSION_SECRET) return env.SESSION_SECRET;
    let secret = await env.PULSE_KV.get("auth_session_secret");
    if (!secret) {
        secret = bytesToHex(crypto.getRandomValues(new Uint8Array(32)));
        await env.PULSE_KV.put("auth_session_secret", secret);
    }
    return secret;
}

async function signValue(value, secret) {
    const enc = new TextEncoder();
    const key = await crypto.subtle.importKey(
        "raw",
        enc.encode(secret),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"]
    );
    const sig = await crypto.subtle.sign("HMAC", key, enc.encode(value));
    return bytesToHex(sig);
}

export async function getUsers(env) {
    const raw = await env.PULSE_KV.get("auth_users");
    return raw ? JSON.parse(raw) : [];
}

async function saveUsers(env, users) {
    await env.PULSE_KV.put("auth_users", JSON.stringify(users));
}

export async function getAuthenticatedUser(request, env) {
    if (!env.PULSE_KV) return null;
    const cookieHeader = request.headers.get("Cookie") || "";
    const match = cookieHeader.match(/(?:^|;\s*)cp_session=([^;]+)/);
    if (!match) return null;

    const token = decodeURIComponent(match[1]);
    const parts = token.split(".");
    if (parts.length !== 3) return null;

    const [userId, expStr, sig] = parts;
    const exp = Number(expStr);
    if (!exp || Date.now() > exp) return null;

    const secret = await getOrCreateSecret(env);
    const expectedSig = await signValue(`${userId}.${expStr}`, secret);
    if (sig !== expectedSig) return null;

    const users = await getUsers(env);
    const user = users.find((u) => u.id === userId);
    if (!user) return null;

    return {
        id: user.id,
        username: user.username,
        displayName: user.displayName,
        role: user.role
    };
}

async function buildSessionCookie(userId, env, isHttps) {
    const secret = await getOrCreateSecret(env);
    const exp = Date.now() + SESSION_TTL_SECONDS * 1000;
    const sig = await signValue(`${userId}.${exp}`, secret);
    const token = `${userId}.${exp}.${sig}`;
    const secureFlag = isHttps ? " Secure;" : "";
    return `${COOKIE_NAME}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax;${secureFlag} Max-Age=${SESSION_TTL_SECONDS}`;
}

function clearSessionCookie(isHttps) {
    const secureFlag = isHttps ? " Secure;" : "";
    return `${COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax;${secureFlag} Max-Age=0`;
}

export async function onRequestGet({ request, env }) {
    if (!env.PULSE_KV) {
        return jsonResponse({ error: "PULSE_KV binding is not configured in Cloudflare Pages." }, 500);
    }

    const users = await getUsers(env);
    const currentUser = await getAuthenticatedUser(request, env);

    const payload = {
        needsSetup: users.length === 0,
        user: currentUser
    };

    if (currentUser && currentUser.role === "admin") {
        payload.team = users.map((u) => ({
            id: u.id,
            username: u.username,
            displayName: u.displayName,
            role: u.role,
            createdAt: u.createdAt
        }));
    }

    return jsonResponse(payload);
}

export async function onRequestPost({ request, env }) {
    if (!env.PULSE_KV) {
        return jsonResponse({ error: "PULSE_KV binding is not configured in Cloudflare Pages." }, 500);
    }

    const isHttps = new URL(request.url).protocol === "https:";
    const body = await request.json().catch(() => ({}));
    const action = body.action;

    if (action === "logout") {
        return jsonResponse({ ok: true }, 200, { "Set-Cookie": clearSessionCookie(isHttps) });
    }

    const users = await getUsers(env);

    // 1. Initial Admin Setup (Only allowed when zero users exist)
    if (action === "setup") {
        if (users.length > 0) {
            return jsonResponse({ error: "Admin account already exists. Please sign in." }, 400);
        }
        const displayName = String(body.displayName || "").trim();
        const username = String(body.username || "").trim().toLowerCase();
        const password = String(body.password || "");

        if (!displayName || !username || password.length < 6) {
            return jsonResponse({ error: "Name, username, and a password (min 6 chars) are required." }, 400);
        }

        const salt = bytesToHex(crypto.getRandomValues(new Uint8Array(16)));
        const passwordHash = await hashPassword(password, salt);
        const newAdmin = {
            id: "usr_" + crypto.randomUUID(),
            username,
            displayName,
            role: "admin",
            salt,
            passwordHash,
            createdAt: Date.now()
        };

        await saveUsers(env, [newAdmin]);
        const cookie = await buildSessionCookie(newAdmin.id, env, isHttps);

        return jsonResponse(
            {
                ok: true,
                user: { id: newAdmin.id, username: newAdmin.username, displayName: newAdmin.displayName, role: newAdmin.role }
            },
            200,
            { "Set-Cookie": cookie }
        );
    }

    // 2. Standard Login
    if (action === "login") {
        const username = String(body.username || "").trim().toLowerCase();
        const password = String(body.password || "");
        const matched = users.find((u) => u.username === username);

        if (!matched) {
            return jsonResponse({ error: "Invalid username or password." }, 401);
        }

        const candidateHash = await hashPassword(password, matched.salt);
        if (candidateHash !== matched.passwordHash) {
            return jsonResponse({ error: "Invalid username or password." }, 401);
        }

        const cookie = await buildSessionCookie(matched.id, env, isHttps);
        return jsonResponse(
            {
                ok: true,
                user: { id: matched.id, username: matched.username, displayName: matched.displayName, role: matched.role }
            },
            200,
            { "Set-Cookie": cookie }
        );
    }

    // All actions below require a logged-in user
    const currentUser = await getAuthenticatedUser(request, env);
    if (!currentUser) {
        return jsonResponse({ error: "Unauthorized" }, 401);
    }

    // 3. Change Own Password
    if (action === "change_password") {
        const currentPassword = String(body.currentPassword || "");
        const newPassword = String(body.newPassword || "");
        if (newPassword.length < 6) {
            return jsonResponse({ error: "New password must be at least 6 characters." }, 400);
        }

        const target = users.find((u) => u.id === currentUser.id);
        const checkHash = await hashPassword(currentPassword, target.salt);
        if (checkHash !== target.passwordHash) {
            return jsonResponse({ error: "Current password is incorrect." }, 400);
        }

        target.salt = bytesToHex(crypto.getRandomValues(new Uint8Array(16)));
        target.passwordHash = await hashPassword(newPassword, target.salt);
        await saveUsers(env, users);
        return jsonResponse({ ok: true });
    }

    // 4. Admin-only Team Management
    if (currentUser.role !== "admin") {
        return jsonResponse({ error: "Admin permissions required." }, 403);
    }

    if (action === "create_user") {
        const displayName = String(body.displayName || "").trim();
        const username = String(body.username || "").trim().toLowerCase();
        const password = String(body.password || "");
        const role = body.role === "admin" ? "admin" : "member";

        if (!displayName || !username || password.length < 6) {
            return jsonResponse({ error: "Name, username, and password (min 6 chars) are required." }, 400);
        }
        if (users.some((u) => u.username === username)) {
            return jsonResponse({ error: "That username is already taken." }, 409);
        }

        const salt = bytesToHex(crypto.getRandomValues(new Uint8Array(16)));
        const passwordHash = await hashPassword(password, salt);
        users.push({
            id: "usr_" + crypto.randomUUID(),
            username,
            displayName,
            role,
            salt,
            passwordHash,
            createdAt: Date.now()
        });

        await saveUsers(env, users);
        return jsonResponse({ ok: true });
    }

    if (action === "delete_user") {
        const targetId = String(body.userId || "");
        if (targetId === currentUser.id) {
            return jsonResponse({ error: "You cannot delete your own logged-in account." }, 400);
        }
        const filtered = users.filter((u) => u.id !== targetId);
        await saveUsers(env, filtered);
        return jsonResponse({ ok: true });
    }

    return jsonResponse({ error: "Unknown action" }, 400);
}
