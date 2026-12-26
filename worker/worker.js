import { DurableObject } from "cloudflare:workers";

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
  "Access-Control-Max-Age": "86400",
};

const MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MB
const SESSION_TTL_MS = 180 * 24 * 60 * 60 * 1000; // 180 dias
const PBKDF2_ITERATIONS = 100000;
const MAX_HISTORY = 200;

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...CORS_HEADERS,
    },
  });
}

function norm(s) {
  return (s || "")
    .toString()
    .toLowerCase()
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .trim();
}

function toHex(buf) {
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function fromHex(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

function randomHex(byteLen = 32) {
  const arr = new Uint8Array(byteLen);
  crypto.getRandomValues(arr);
  return toHex(arr);
}

async function sha256Bytes(str) {
  const enc = new TextEncoder().encode(str);
  return new Uint8Array(await crypto.subtle.digest("SHA-256", enc));
}

async function sha256Hex(str) {
  return toHex(await sha256Bytes(str));
}

async function hashPassword(password, saltHex) {
  const enc = new TextEncoder();
  const baseKey = await crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: fromHex(saltHex),
      iterations: PBKDF2_ITERATIONS,
      hash: "SHA-256",
    },
    baseKey,
    256
  );
  return toHex(bits);
}

async function verifyPassword(password, saltHex, expectedHashHex) {
  const computedHex = await hashPassword(password, saltHex);
  const [a, b] = await Promise.all([
    sha256Bytes(computedHex),
    sha256Bytes(expectedHashHex),
  ]);
  return crypto.subtle.timingSafeEqual(a, b);
}

async function readJsonLimited(request) {
  const contentLength = Number(request.headers.get("content-length") || 0);
  if (contentLength > MAX_BODY_BYTES) {
    throw new Error("BODY_TOO_LARGE");
  }
  const buf = await request.arrayBuffer();
  if (buf.byteLength > MAX_BODY_BYTES) {
    throw new Error("BODY_TOO_LARGE");
  }
  const text = new TextDecoder().decode(buf);
  if (!text) return {};
  return JSON.parse(text);
}

function extractToken(request, url) {
  const auth = request.headers.get("Authorization") || "";
  if (auth.startsWith("Bearer ")) {
    const t = auth.slice(7).trim();
    if (t) return t;
  }
  const qToken = url.searchParams.get("token");
  return qToken ? qToken.trim() : "";
}

async function authenticate(request, url, env) {
  const token = extractToken(request, url);
  if (!token || token.length < 16) return null;
  const tokenHash = await sha256Hex(token);
  const now = Date.now();
  const row = await env.DB.prepare(
    `SELECT s.user_id, s.expires_at, u.email, u.name
     FROM sessions s
     JOIN users u ON u.id = s.user_id
     WHERE s.token_hash = ?1`
  )
    .bind(tokenHash)
    .first();
  if (!row || Number(row.expires_at) < now) {
    return null;
  }
  return {
    tokenHash,
    user: { id: row.user_id, email: row.email, name: row.name || "" },
  };
}

async function createSession(env, userId, deviceName) {
  const rawToken = randomHex(32);
  const tokenHash = await sha256Hex(rawToken);
  const now = Date.now();
  const cleanDevice = (deviceName || "Dispositivo").toString().slice(0, 60);
  await env.DB.prepare(
    `INSERT INTO sessions (token_hash, user_id, device_name, created_at, expires_at)
     VALUES (?1, ?2, ?3, ?4, ?5)`
  )
    .bind(tokenHash, userId, cleanDevice, now, now + SESSION_TTL_MS)
    .run();
  return rawToken;
}

function validateEmail(email) {
  const e = (email || "").toString().trim().toLowerCase();
  if (!e || e.length > 160 || !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(e)) {
    return null;
  }
  return e;
}

export class AccountRoom extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS tvs (
          id TEXT PRIMARY KEY,
          data TEXT NOT NULL,
          updated_at INTEGER NOT NULL,
          deleted INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS categories (
          norm_name TEXT PRIMARY KEY,
          name TEXT NOT NULL,
          updated_at INTEGER NOT NULL,
          deleted INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS history (
          id TEXT PRIMARY KEY,
          data TEXT NOT NULL,
          ts INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS meta (
          key TEXT PRIMARY KEY,
          val TEXT NOT NULL
        );
      `);
    });
  }

  getRev() {
    const row = this.ctx.storage.sql
      .exec("SELECT val FROM meta WHERE key = 'rev'")
      .toArray()[0];
    return row ? Number(row.val) || 0 : 0;
  }

  bumpRev() {
    const next = this.getRev() + 1;
    this.ctx.storage.sql.exec(
      "INSERT INTO meta (key, val) VALUES ('rev', ?) ON CONFLICT(key) DO UPDATE SET val = excluded.val",
      String(next)
    );
    return next;
  }

  snapshot() {
    const sql = this.ctx.storage.sql;
    const tvs = sql
      .exec("SELECT data FROM tvs WHERE deleted = 0 ORDER BY updated_at DESC")
      .toArray()
      .map((r) => JSON.parse(r.data));

    const categories = sql
      .exec("SELECT name FROM categories WHERE deleted = 0 ORDER BY name COLLATE NOCASE ASC")
      .toArray()
      .map((r) => r.name);

    const history = sql
      .exec("SELECT data FROM history ORDER BY ts DESC LIMIT ?", MAX_HISTORY)
      .toArray()
      .map((r) => JSON.parse(r.data));

    return {
      rev: this.getRev(),
      tvs,
      categories,
      history,
      serverTime: Date.now(),
    };
  }

  broadcast(payload) {
    const msg = JSON.stringify(payload);
    for (const ws of this.ctx.getWebSockets()) {
      try {
        ws.send(msg);
      } catch {
        try {
          ws.close(1011, "send_failed");
        } catch {}
      }
    }
  }

  applyOp(op) {
    const sql = this.ctx.storage.sql;
    const now = Date.now();
    if (!op || typeof op !== "object") return false;

    switch (op.op) {
      case "upsert_tv": {
        const tv = op.tv;
        if (!tv || typeof tv.id !== "string" || !tv.id) return false;
        const ts = Number(tv.updatedAt) || now;
        const existing = sql
          .exec("SELECT updated_at FROM tvs WHERE id = ?", tv.id)
          .toArray()[0];
        if (existing && Number(existing.updated_at) > ts) {
          return false; // Mantém edição mais recente (last-write-wins)
        }
        const cleanTv = {
          id: tv.id,
          brand: (tv.brand || "").toString().slice(0, 80),
          model: (tv.model || "").toString().slice(0, 120),
          serial: (tv.serial || "").toString().slice(0, 120),
          osNumber: (tv.osNumber || "").toString().slice(0, 80),
          col: (tv.col || "").toString().slice(0, 30),
          row: (tv.row || "").toString().slice(0, 30),
          category: (tv.category || "Outros").toString().slice(0, 60),
          notes: (tv.notes || "").toString().slice(0, 1000),
          createdAt: Number(tv.createdAt) || ts,
          updatedAt: ts,
        };
        sql.exec(
          "INSERT INTO tvs (id, data, updated_at, deleted) VALUES (?, ?, ?, 0) ON CONFLICT(id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at, deleted = 0",
          cleanTv.id,
          JSON.stringify(cleanTv),
          ts
        );
        const catNorm = norm(cleanTv.category);
        if (catNorm) {
          sql.exec(
            "INSERT INTO categories (norm_name, name, updated_at, deleted) VALUES (?, ?, ?, 0) ON CONFLICT(norm_name) DO UPDATE SET deleted = 0 WHERE excluded.updated_at >= categories.updated_at",
            catNorm,
            cleanTv.category,
            ts
          );
        }
        return true;
      }

      case "delete_tv": {
        if (typeof op.id !== "string" || !op.id) return false;
        const ts = Number(op.updatedAt) || now;
        const existing = sql
          .exec("SELECT updated_at FROM tvs WHERE id = ?", op.id)
          .toArray()[0];
        if (existing && Number(existing.updated_at) > ts) return false;
        sql.exec(
          "INSERT INTO tvs (id, data, updated_at, deleted) VALUES (?, '{}', ?, 1) ON CONFLICT(id) DO UPDATE SET updated_at = excluded.updated_at, deleted = 1",
          op.id,
          ts
        );
        return true;
      }

      case "add_cat": {
        const name = (op.name || "").toString().trim().slice(0, 60);
        const key = norm(name);
        if (!key) return false;
        const ts = Number(op.updatedAt) || now;
        sql.exec(
          "INSERT INTO categories (norm_name, name, updated_at, deleted) VALUES (?, ?, ?, 0) ON CONFLICT(norm_name) DO UPDATE SET name = excluded.name, updated_at = excluded.updated_at, deleted = 0",
          key,
          name,
          ts
        );
        return true;
      }

      case "rename_cat": {
        const oldName = (op.oldName || "").toString().trim();
        const newName = (op.newName || "").toString().trim().slice(0, 60);
        const oldKey = norm(oldName);
        const newKey = norm(newName);
        if (!oldKey || !newKey) return false;
        const ts = Number(op.updatedAt) || now;
        if (oldKey !== newKey) {
          sql.exec(
            "INSERT INTO categories (norm_name, name, updated_at, deleted) VALUES (?, '', ?, 1) ON CONFLICT(norm_name) DO UPDATE SET updated_at = excluded.updated_at, deleted = 1",
            oldKey,
            ts
          );
        }
        sql.exec(
          "INSERT INTO categories (norm_name, name, updated_at, deleted) VALUES (?, ?, ?, 0) ON CONFLICT(norm_name) DO UPDATE SET name = excluded.name, updated_at = excluded.updated_at, deleted = 0",
          newKey,
          newName,
          ts
        );
        const activeTvs = sql
          .exec("SELECT id, data FROM tvs WHERE deleted = 0")
          .toArray();
        for (const r of activeTvs) {
          const tv = JSON.parse(r.data);
          if (norm(tv.category) === oldKey) {
            tv.category = newName;
            tv.updatedAt = Math.max(Number(tv.updatedAt) || 0, ts);
            sql.exec(
              "UPDATE tvs SET data = ?, updated_at = ? WHERE id = ?",
              JSON.stringify(tv),
              tv.updatedAt,
              r.id
            );
          }
        }
        return true;
      }

      case "delete_cat": {
        const name = (op.name || "").toString().trim();
        const key = norm(name);
        if (!key) return false;
        const fallback = (op.fallback || "Outros").toString().trim().slice(0, 60);
        const ts = Number(op.updatedAt) || now;
        sql.exec(
          "INSERT INTO categories (norm_name, name, updated_at, deleted) VALUES (?, '', ?, 1) ON CONFLICT(norm_name) DO UPDATE SET updated_at = excluded.updated_at, deleted = 1",
          key,
          ts
        );
        const fbKey = norm(fallback);
        if (fbKey && fbKey !== key) {
          sql.exec(
            "INSERT INTO categories (norm_name, name, updated_at, deleted) VALUES (?, ?, ?, 0) ON CONFLICT(norm_name) DO NOTHING",
            fbKey,
            fallback,
            ts
          );
        }
        const activeTvs = sql
          .exec("SELECT id, data FROM tvs WHERE deleted = 0")
          .toArray();
        for (const r of activeTvs) {
          const tv = JSON.parse(r.data);
          if (norm(tv.category) === key) {
            tv.category = fallback;
            tv.updatedAt = Math.max(Number(tv.updatedAt) || 0, ts);
            sql.exec(
              "UPDATE tvs SET data = ?, updated_at = ? WHERE id = ?",
              JSON.stringify(tv),
              tv.updatedAt,
              r.id
            );
          }
        }
        return true;
      }

      case "add_history": {
        const entry = op.entry;
        if (!entry || typeof entry.id !== "string" || !entry.id) return false;
        const ts = Number(entry.ts) || now;
        const clean = {
          id: entry.id,
          type: (entry.type || "info").toString().slice(0, 20),
          title: (entry.title || "").toString().slice(0, 160),
          detail: (entry.detail || "").toString().slice(0, 400),
          ts,
        };
        sql.exec(
          "INSERT OR REPLACE INTO history (id, data, ts) VALUES (?, ?, ?)",
          clean.id,
          JSON.stringify(clean),
          ts
        );
        sql.exec(
          "DELETE FROM history WHERE id NOT IN (SELECT id FROM history ORDER BY ts DESC LIMIT ?)",
          MAX_HISTORY
        );
        return true;
      }

      case "clear_history": {
        sql.exec("DELETE FROM history");
        return true;
      }

      case "clear_all": {
        const ts = Number(op.updatedAt) || now;
        sql.exec("UPDATE tvs SET deleted = 1, updated_at = ? WHERE deleted = 0", ts);
        sql.exec("DELETE FROM history");
        return true;
      }

      case "bulk_merge": {
        let changed = false;
        if (Array.isArray(op.categories)) {
          for (const c of op.categories) {
            if (this.applyOp({ op: "add_cat", name: c, updatedAt: now })) changed = true;
          }
        }
        if (Array.isArray(op.tvs)) {
          for (const tv of op.tvs) {
            if (this.applyOp({ op: "upsert_tv", tv })) changed = true;
          }
        }
        if (Array.isArray(op.history)) {
          for (const entry of op.history.slice(0, MAX_HISTORY)) {
            if (this.applyOp({ op: "add_history", entry })) changed = true;
          }
        }
        return changed;
      }

      case "replace_all": {
        const ts = Number(op.updatedAt) || now;
        sql.exec("UPDATE tvs SET deleted = 1, updated_at = ? WHERE deleted = 0", ts);
        sql.exec("DELETE FROM categories");
        sql.exec("DELETE FROM history");
        if (Array.isArray(op.categories)) {
          for (const c of op.categories) {
            this.applyOp({ op: "add_cat", name: c, updatedAt: ts });
          }
        }
        if (Array.isArray(op.tvs)) {
          for (const tv of op.tvs) {
            this.applyOp({ op: "upsert_tv", tv: { ...tv, updatedAt: Number(tv.updatedAt) || ts } });
          }
        }
        if (Array.isArray(op.history)) {
          for (const entry of op.history.slice(0, MAX_HISTORY)) {
            this.applyOp({ op: "add_history", entry });
          }
        }
        return true;
      }

      default:
        return false;
    }
  }

  async getState() {
    return this.snapshot();
  }

  async applyOps(ops, clientId = "") {
    let changed = false;
    const list = Array.isArray(ops) ? ops : [ops];
    for (const op of list) {
      if (this.applyOp(op)) changed = true;
    }
    const rev = changed ? this.bumpRev() : this.getRev();
    if (changed) {
      this.broadcast({ type: "sync", rev, clientId: (clientId || "").toString().slice(0, 40) });
    }
    return this.snapshot();
  }

  async fetch(request) {
    if (request.headers.get("Upgrade") !== "websocket") {
      return new Response("Expected WebSocket", { status: 426 });
    }
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    this.ctx.acceptWebSocket(server);
    try {
      server.send(JSON.stringify({ type: "hello", rev: this.getRev() }));
    } catch {}
    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage(ws, message) {
    if (message === "ping") {
      try {
        ws.send(JSON.stringify({ type: "pong", rev: this.getRev() }));
      } catch {}
    }
  }

  async webSocketClose(ws) {
    try {
      ws.close();
    } catch {}
  }

  async webSocketError(ws) {
    try {
      ws.close();
    } catch {}
  }
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const { pathname } = url;

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    try {
      // Health check
      if (pathname === "/" || pathname === "/health") {
        return json({ ok: true, service: "tvstock-sync", ts: Date.now() });
      }

      // --- AUTH ---
      if (pathname === "/api/auth/register" && request.method === "POST") {
        const body = await readJsonLimited(request);
        const email = validateEmail(body.email);
        const password = (body.password || "").toString();
        const name = (body.name || "").toString().trim().slice(0, 80);

        if (!email) {
          return json({ error: "Informe um e-mail válido." }, 400);
        }
        if (password.length < 6) {
          return json({ error: "A senha deve ter pelo menos 6 caracteres." }, 400);
        }

        const existing = await env.DB.prepare("SELECT id FROM users WHERE email = ?1")
          .bind(email)
          .first();
        if (existing) {
          return json({ error: "Este e-mail já possui uma conta. Use 'Entrar'." }, 409);
        }

        const userId = crypto.randomUUID();
        const salt = randomHex(16);
        const passwordHash = await hashPassword(password, salt);
        const now = Date.now();

        await env.DB.prepare(
          `INSERT INTO users (id, email, name, password_hash, salt, created_at)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6)`
        )
          .bind(userId, email, name, passwordHash, salt, now)
          .run();

        const token = await createSession(env, userId, body.deviceName);
        console.log(JSON.stringify({ event: "register", userId }));
        return json({ token, user: { id: userId, email, name } }, 201);
      }

      if (pathname === "/api/auth/login" && request.method === "POST") {
        const body = await readJsonLimited(request);
        const email = validateEmail(body.email);
        const password = (body.password || "").toString();

        if (!email || !password) {
          return json({ error: "Informe e-mail e senha." }, 400);
        }

        const row = await env.DB.prepare(
          "SELECT id, email, name, password_hash, salt FROM users WHERE email = ?1"
        )
          .bind(email)
          .first();
        if (!row) {
          return json({ error: "E-mail ou senha incorretos." }, 401);
        }

        const ok = await verifyPassword(password, row.salt, row.password_hash);
        if (!ok) {
          return json({ error: "E-mail ou senha incorretos." }, 401);
        }

        const token = await createSession(env, row.id, body.deviceName);
        // Clean expired sessions opportunistically
        ctx.waitUntil(
          env.DB.prepare("DELETE FROM sessions WHERE expires_at < ?1")
            .bind(Date.now())
            .run()
        );
        console.log(JSON.stringify({ event: "login", userId: row.id }));
        return json({
          token,
          user: { id: row.id, email: row.email, name: row.name || "" },
        });
      }

      // All endpoints below require authentication
      if (pathname === "/api/auth/logout" && request.method === "POST") {
        const session = await authenticate(request, url, env);
        if (session) {
          await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?1")
            .bind(session.tokenHash)
            .run();
        }
        return json({ ok: true });
      }

      if (pathname === "/api/auth/me" && request.method === "GET") {
        const session = await authenticate(request, url, env);
        if (!session) return json({ error: "Sessão expirada. Entre novamente." }, 401);
        const countRow = await env.DB.prepare(
          "SELECT COUNT(*) as total FROM sessions WHERE user_id = ?1 AND expires_at > ?2"
        )
          .bind(session.user.id, Date.now())
          .first();
        return json({
          user: session.user,
          devices: Number(countRow?.total) || 1,
        });
      }

      // --- SYNC ---
      if (pathname === "/api/ws") {
        const session = await authenticate(request, url, env);
        if (!session) return new Response("Unauthorized", { status: 401 });
        const stub = env.ACCOUNT_ROOM.getByName(session.user.id);
        return stub.fetch(request);
      }

      if (pathname === "/api/sync/state" && request.method === "GET") {
        const session = await authenticate(request, url, env);
        if (!session) return json({ error: "Sessão expirada. Entre novamente." }, 401);
        const stub = env.ACCOUNT_ROOM.getByName(session.user.id);
        const state = await stub.getState();
        return json(state);
      }

      if (pathname === "/api/sync/op" && request.method === "POST") {
        const session = await authenticate(request, url, env);
        if (!session) return json({ error: "Sessão expirada. Entre novamente." }, 401);
        const body = await readJsonLimited(request);
        const ops = Array.isArray(body.ops) ? body.ops : body.op ? [body] : [];
        if (!ops.length) {
          return json({ error: "Nenhuma operação recebida." }, 400);
        }
        const stub = env.ACCOUNT_ROOM.getByName(session.user.id);
        const state = await stub.applyOps(ops, body.clientId || "");
        return json(state);
      }

      return json({ error: "Rota não encontrada." }, 404);
    } catch (err) {
      if (err instanceof Error && err.message === "BODY_TOO_LARGE") {
        return json({ error: "Payload muito grande (máx. 2 MB)." }, 413);
      }
      if (err instanceof SyntaxError) {
        return json({ error: "JSON inválido." }, 400);
      }
      console.error(
        JSON.stringify({
          event: "unhandled_error",
          path: pathname,
          error: err instanceof Error ? err.message : String(err),
        })
      );
      return json({ error: "Erro interno no servidor." }, 500);
    }
  },
};
