const DEFAULTS = [
  {name: "Bus Stop 9", path: "games/bus-stop-9/index.html"},
  {name: "Room 114", path: "games/room-114/index.html"},
  {name: "Dead Air", path: "games/dead-air/index.html"}
];
const enc = new TextEncoder();
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("");
async function hash(password, salt) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  return hex(await crypto.subtle.deriveBits({name: "PBKDF2", hash: "SHA-256", salt: enc.encode(salt), iterations: 100000}, key, 256));
}

export default {
  async fetch(request, env) {
    const path = new URL(request.url).pathname;
    if (path !== "/api/games" && path !== "/api/status") return env.ASSETS.fetch(request);
    const reply = (data, status = 200) => Response.json(data, {status, headers: {"Cache-Control": "no-store"}});
    if (!env.GAMES) return reply({error: "Setup: add a KV binding named GAMES, then upload the site again."}, 500);

    const admin = await env.GAMES.get("admin", "json");
    if (path === "/api/status") return reply({setup: !!admin});

    let games = (await env.GAMES.get("games", "json")) || DEFAULTS;
    if (request.method === "GET") return reply(games);
    if (request.method !== "POST") return reply({error: "Not allowed."}, 405);

    const body = await request.json().catch(() => ({}));
    const username = String(body.username || "").trim().toLowerCase();
    const password = String(body.password || "");

    if (body.action === "setup") {
      if (admin) return reply({error: "A login already exists."}, 403);
      if (!username || password.length < 8) return reply({error: "Use a username and a password of 8+ characters."}, 400);
      const salt = crypto.randomUUID();
      await env.GAMES.put("admin", JSON.stringify({username, salt, hash: await hash(password, salt)}));
      return reply(games);
    }

    if (!admin) return reply({error: "Create your login first."}, 403);
    if (username !== admin.username || await hash(password, admin.salt) !== admin.hash) {
      await new Promise(r => setTimeout(r, 1000));
      return reply({error: "Wrong username or password."}, 401);
    }
    if (body.action === "check") return reply(games);

    const {name, remove} = body;
    const gamePath = body.path;
    if (typeof gamePath !== "string" || !gamePath.startsWith("games/")) return reply({error: "Path must start with games/."}, 400);
    games = games.filter(g => g.path !== gamePath);
    if (!remove) {
      if (typeof name !== "string" || !name.trim()) return reply({error: "Enter a game name."}, 400);
      games.push({name: name.trim(), path: gamePath});
    }
    await env.GAMES.put("games", JSON.stringify(games));
    return reply(games);
  }
};
