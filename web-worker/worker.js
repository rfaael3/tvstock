const UPSTREAM_BASE = "https://raw.githubusercontent.com/rfaael3/tvstock/main/";

const ALLOWED_FILES = {
  "/": { file: "index.html", type: "text/html; charset=utf-8", cache: "public, max-age=60" },
  "/index.html": { file: "index.html", type: "text/html; charset=utf-8", cache: "public, max-age=60" },
  "/manifest.json": { file: "manifest.json", type: "application/manifest+json; charset=utf-8", cache: "public, max-age=300" },
  "/sw.js": { file: "sw.js", type: "application/javascript; charset=utf-8", cache: "no-cache" },
  "/icon.svg": { file: "icon.svg", type: "image/svg+xml", cache: "public, max-age=86400" },
  "/icon-192.png": { file: "icon-192.png", type: "image/png", cache: "public, max-age=86400" },
  "/icon-512.png": { file: "icon-512.png", type: "image/png", cache: "public, max-age=86400" },
  "/version.json": { file: "version.json", type: "application/json; charset=utf-8", cache: "no-store" },
  "/favicon.ico": { file: "icon-192.png", type: "image/png", cache: "public, max-age=86400" },
};

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const entry = ALLOWED_FILES[url.pathname];
    if (!entry) {
      return new Response("Não encontrado", {
        status: 404,
        headers: { "Content-Type": "text/plain; charset=utf-8" },
      });
    }

    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response("Method Not Allowed", { status: 405 });
    }

    const upstreamUrl = UPSTREAM_BASE + entry.file;
    const cache = caches.default;
    const cacheKey = new Request(url.origin + "/" + entry.file, { method: "GET" });

    try {
      const upstreamRes = await fetch(upstreamUrl, {
        cf: { cacheTtl: entry.cache === "no-store" ? 0 : 60 },
      });

      if (upstreamRes.ok) {
        const headers = new Headers();
        headers.set("Content-Type", entry.type);
        headers.set("Cache-Control", entry.cache);
        headers.set("X-Content-Type-Options", "nosniff");
        headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
        if (entry.file === "sw.js") {
          headers.set("Service-Worker-Allowed", "/");
        }
        const body = await upstreamRes.arrayBuffer();
        const res = new Response(request.method === "HEAD" ? null : body, {
          status: 200,
          headers,
        });
        if (entry.cache !== "no-store") {
          ctx.waitUntil(cache.put(cacheKey, new Response(body, { status: 200, headers })));
        }
        return res;
      }

      const cached = await cache.match(cacheKey);
      if (cached) return cached;
      return new Response("Erro ao carregar arquivo", { status: 502 });
    } catch (err) {
      console.error(JSON.stringify({ event: "web_fetch_error", file: entry.file, error: String(err) }));
      const cached = await cache.match(cacheKey);
      if (cached) return cached;
      return new Response("Serviço temporariamente indisponível", { status: 503 });
    }
  },
};
