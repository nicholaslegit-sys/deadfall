// Deadfall's collector for opt-in threat counts and crash reports.
// Every rule here is a promise in docs/privacy.md: change the two together.

const KINDS = ["stealer", "ransomware", "dropper", "miner", "clipper", "spyware", "persistence", "malware", "tamper"];
// How a tripwire was sprung: which kind of bait, or one of the user's real guarded files. Stored as "trip.<type>".
const TRIPS = ["browser", "wallet", "devkey", "messaging", "custom", "guarded"];
const VERSION = /^\d{1,4}\.\d{1,4}\.\d{1,4}$/;
const PRINTABLE = /^[\x20-\x7E]+$/;
// When it's full, a new crash takes the place of the least-reported, longest-quiet one: there is always room, so junk
// can't lock real crashes out.
const MAX_SIGNATURES = 2000;
// A launch sends at most five crash reports; more than this from one site (an IPv6 /48) in a day is someone else.
const CRASHES_PER_DAY = 5;
// An anonymous ID costs its Mac about a second of work, once: nothing for a Mac, a lot for someone minting thousands.
// Each ID_STEP IDs given out in a day doubles the work for the next, so whoever tries to use up the day's IDs pays
// more for every one, and a Mac on a quiet day still pays a second.
// Never more than six extra bits (28 in all): the app gives up past that, so asking more would lock every Mac out.
const WORK_BITS = 22, ID_STEP = 250, MAX_EXTRA_BITS = 6;
// New IDs a connection may get in a day (a few Macs behind one router), and new IDs in all: high enough that minting
// the day's IDs to lock others out takes thousands of addresses, each paying the full work.
const IDS_PER_CONNECTION = 3, IDS_PER_DAY = 20000;
// Macs counted from one connection in a day, and from one IPv6 site (/48), which holds 65,536 /64s.
const COUNTED_PER_CONNECTION = 5, COUNTED_PER_SITE = 20;
// The most one report adds to any kind or tripwire: a stockpile of IDs can move the map only so far.
const PER_REPORT = 10;
// A country's numbers for today show once this many Macs there have reported, so the hourly numbers can't be diffed
// into one Mac's report. Until then they count in the totals only; after the day ends they show in full.
const FEW = 3;
// After a year a Mac quietly gets a new ID, so nothing ties its reports together for longer.
const ID_DAYS = 365;
const ID = /^[0-9a-f]{32}$/;

const day = (offset = 0) => new Date(Date.now() - offset * 864e5).toISOString().slice(0, 10);
const hex = (bytes) => [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("");
const sha256 = async (s) => hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));
const json = (body, status = 200, extra = {}) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", "x-content-type-options": "nosniff", "cache-control": "no-store", ...extra },
  });
const hasExactly = (o, keys) =>
  o !== null && typeof o === "object" && !Array.isArray(o) &&
  Object.keys(o).length === keys.length && keys.every((k) => Object.hasOwn(o, k));

async function body(request, max) {
  // JSON only: a web page can't send that without asking first, and nothing here answers that question, so no site
  // can make its visitors' browsers send reports.
  if (!/^application\/json\s*(;|$)/i.test(request.headers.get("content-type") ?? "")) return { status: 415 };
  const length = request.headers.get("content-length");
  if (length === null || !/^\d+$/.test(length)) return { status: 411 };
  if (Number(length) > max) return { status: 413 };
  const text = await request.text();
  if (text.length > max) return { status: 413 };
  try { return { value: JSON.parse(text) }; } catch { return { status: 400 }; }
}

// {"v":2,"id":"…","app":"0.9.1","counts":{"stealer":2},"tripwires":{"wallet":1}}: known names only, each 1…50.
// tripwires is optional, and a breakdown of stealer catches already in counts, so never more of them than that.
// Version 1, without an ID, is turned away: anyone could send it from as many connections as they have.
function counts(b) {
  const keys = b && typeof b === "object" && Object.hasOwn(b, "tripwires") ? ["v", "id", "app", "counts", "tripwires"] : ["v", "id", "app", "counts"];
  if (!hasExactly(b, keys) || b.v !== 2 || typeof b.id !== "string" || !ID.test(b.id) || typeof b.app !== "string" || !VERSION.test(b.app)) return null;
  const tally = (o, names) => {
    if (o === null || typeof o !== "object" || Array.isArray(o)) return null;
    const e = Object.entries(o);
    return e.length >= 1 && e.length <= names.length && e.every(([k, n]) => names.includes(k) && Number.isInteger(n) && n >= 1 && n <= 50) ? e : null;
  };
  const kinds = tally(b.counts, KINDS);
  const trips = keys.length === 5 ? tally(b.tripwires, TRIPS) : [];
  if (!kinds || !trips) return null;
  const stealers = Object.hasOwn(b.counts, "stealer") ? b.counts.stealer : 0;
  if (trips.reduce((a, [, n]) => a + n, 0) > stealers) return null;
  // Each name counts up to PER_REPORT, and the tripwires still never more than the stealer catches they break down.
  let room = Math.min(stealers, PER_REPORT);
  const tripped = trips.map(([t, n]) => { const m = Math.min(n, room); room -= m; return ["trip." + t, m]; }).filter(([, n]) => n > 0);
  return [...kinds.map(([k, n]) => [k, Math.min(n, PER_REPORT)]), ...tripped];
}

// {"v":1,"day":"2026-12-13","work":"1f3a…"}: today, and a nonce whose hash with it starts with WORK_BITS zero bits.
function registration(b) {
  return hasExactly(b, ["v", "day", "work"]) && b.v === 1 && typeof b.day === "string" && typeof b.work === "string" && /^[0-9a-f]{1,16}$/.test(b.work);
}

export function zeroBits(hexDigest) {
  let n = 0;
  for (const c of hexDigest) {
    const v = parseInt(c, 16);
    if (v) return n + Math.clz32(v) - 28;
    n += 4;
  }
  return n;
}

// A stripped crash report. No string may hold a path, and at least one frame must be Deadfall's own.
function crash(b) {
  const text = (s, max) => typeof s === "string" && s.length <= max && PRINTABLE.test(s) && !s.includes("/");
  return hasExactly(b, ["v", "app", "os", "arch", "process", "exception", "frames"]) && b.v === 1 &&
    typeof b.app === "string" && VERSION.test(b.app) &&
    typeof b.os === "string" && /^\d{1,3}(\.\d{1,3}){0,2}$/.test(b.os) &&
    (b.arch === "arm64" || b.arch === "x86_64") &&
    (b.process === "Deadfall" || b.process === "deadfalld") &&
    text(b.exception, 120) &&
    Array.isArray(b.frames) && b.frames.length >= 1 && b.frames.length <= 40 &&
    b.frames.every((f) => text(f, 200)) &&
    b.frames.some((f) => /^(Deadfall|deadfalld)( |$)/.test(f));
}

// IPv4 as it is; IPv6 by its /64, which one home or one server usually holds whole, so it can't buy a fresh identity
// per address. New IDs go by the /48, the most a single site is given, and what a free tunnel hands anyone.
export function network(ip, prefix = 64) {
  const mapped = ip.match(/:(\d{1,3}(\.\d{1,3}){3})$/);
  if (!ip.includes(":") || mapped) return mapped ? mapped[1] : ip;
  const [head, tail] = ip.toLowerCase().split("%")[0].split("::");
  const h = head ? head.split(":") : [], t = tail ? tail.split(":") : [];
  const groups = tail === undefined ? h : [...h, ...Array(Math.max(0, 8 - h.length - t.length)).fill("0"), ...t];
  return groups.slice(0, prefix / 16).map((g) => g.padStart(4, "0")).join(":") + `::/${prefix}`;
}

// A day's salt: random, kept in KV until a minute after the day ends, then gone. Never in D1, whose Time Travel keeps
// 7-30 days of restorable history. The hourly job makes tomorrow's an hour ahead, so no request ever finds it missing.
async function makeSalt(env, d) {
  let v = await env.SALT.get(d);
  if (!v) {
    v = hex(crypto.getRandomValues(new Uint8Array(32)));
    // Limit: if the 23:01 run failed, isolates racing at midnight can pick different salts and count a Mac twice that day.
    await env.SALT.put(d, v, { expiration: Date.parse(d + "T00:00:00Z") / 1000 + 86400 + 60 });
  }
  return v;
}

let salt = { day: "", v: "" };
async function saltFor(env, today) {
  if (salt.day !== today) salt = { day: today, v: await makeSalt(env, today) };
  return salt.v;
}

// The connection, as a hash with the day's salt. The IP address itself never reaches storage.
// `kind` keeps one use's hashes from matching another's: without the salt, gone after the day, nobody can compute either.
async function connection(request, env, today, kind = "", prefix = 64) {
  return sha256((await saltFor(env, today)) + kind + network(request.headers.get("cf-connecting-ip") ?? "", prefix));
}

// One more use of a capped daily allowance: false once it's used up.
async function spend(env, today, h, max) {
  const r = await env.DB.prepare("INSERT INTO quota (day, h, n) VALUES (?, ?, 1) ON CONFLICT (day, h) DO UPDATE SET n = n + 1 WHERE n < ?").bind(today, h, max).run();
  return r.meta.changes > 0;
}
const enough = () => json({ error: "enough for today" }, 429, { "retry-after": "86400" });

// A new anonymous ID, for a Mac that showed its work. Only the ID's hash and today's date are kept.
async function postRegister(request, env, today) {
  const { status, value } = await body(request, 256);
  if (status) return json({ error: "bad request" }, status);
  if (!registration(value)) return json({ error: "malformed" }, 400);
  if (value.day !== today) return json({ error: "wrong day", today }, 400);
  const proof = await sha256(`deadfall-register\n${value.day}\n${value.work}`);
  const given = (await env.DB.prepare("SELECT n FROM quota WHERE day = ? AND h = 'ids'").bind(today).first())?.n ?? 0;
  const bits = (Number(env.WORK_BITS) || WORK_BITS) + Math.min(MAX_EXTRA_BITS, Math.floor(given / (Number(env.ID_STEP) || ID_STEP)));
  if (zeroBits(proof) < bits) return json({ error: "not enough work", bits }, 400);
  // The connection's allowance first: a connection that has used it up writes nothing more.
  if (!(await spend(env, today, await connection(request, env, today, "id:", 48), IDS_PER_CONNECTION))) return enough();
  // Each piece of work buys one ID.
  if (!(await env.DB.prepare("INSERT OR IGNORE INTO seen (day, h) VALUES (?, ?)").bind(today, "work:" + proof).run()).meta.changes)
    return json({ error: "work already used" }, 400);
  if (!(await spend(env, today, "ids", IDS_PER_DAY))) return enough();
  const id = hex(crypto.getRandomValues(new Uint8Array(16)));
  await env.DB.prepare("INSERT INTO installs (h, since) VALUES (?, ?)").bind(await sha256(id), today).run();
  return json({ id }, 201);
}

async function postCatches(request, env, today) {
  const { status, value } = await body(request, 2048);
  if (status) return json({ error: "bad request" }, status);
  const entries = counts(value);
  if (!entries) return json({ error: "malformed" }, 400);
  if (!(await env.DB.prepare("SELECT 1 FROM installs WHERE h = ?").bind(await sha256(value.id)).first())) return json({ error: "unknown id" }, 403);
  // Once a day per ID, marked under the day's salt: when the salt is gone, nobody can tell which days an ID reported.
  // Looked up before the allowances, so sending one ID again can't use up a shared address's for the Macs behind it.
  const mark = await sha256((await saltFor(env, today)) + "install:" + value.id);
  if (await env.DB.prepare("SELECT 1 FROM seen WHERE day = ? AND h = ?").bind(today, mark).first()) return json({ counted: false });
  if (!(await spend(env, today, await connection(request, env, today, "counted:"), COUNTED_PER_CONNECTION))) return enough();
  if (!(await spend(env, today, await connection(request, env, today, "counted48:", 48), COUNTED_PER_SITE))) return enough();
  const country = /^[A-Z][A-Z0-9]$/.test(request.cf?.country ?? "") ? request.cf.country : "XX";
  const first = await env.DB.prepare("INSERT OR IGNORE INTO seen (day, h) VALUES (?, ?)").bind(today, mark).run();
  if (!first.meta.changes) return json({ counted: false });
  // "macs" counts the Macs that reported from a country today, for FEW; the stats skip it as an unknown kind.
  await env.DB.batch([...entries, ["macs", 1]].map(([kind, n]) =>
    env.DB.prepare("INSERT INTO daily (day, country, kind, n) VALUES (?, ?, ?, ?) ON CONFLICT (day, country, kind) DO UPDATE SET n = n + excluded.n")
      .bind(today, country, kind, n)));
  return json({ counted: true });
}

async function postCrash(request, env, today, who) {
  const { status, value } = await body(request, 16384);
  if (status) return json({ error: "bad request" }, status);
  if (!crash(value)) return json({ error: "malformed" }, 400);
  // Its own salted hash, so a connection's crash reports can't be matched to its threat counts.
  const quota = await env.DB.prepare("INSERT INTO crashseen (day, h, n) VALUES (?, ?, 1) ON CONFLICT (day, h) DO UPDATE SET n = n + 1 WHERE n < ?")
    .bind(today, await connection(request, env, today, "crash:", 48), CRASHES_PER_DAY).run();
  if (!quota.meta.changes) return json({ error: "enough for today" }, 429, { "retry-after": "86400" });
  // Grouped by where it happened: the program, the kind of crash, and the top of the stack without offsets.
  const where = [value.process, value.exception.split(" ")[0], ...value.frames.slice(0, 8).map((f) => f.replace(/ \+ \d+$/, ""))];
  const sig = (await sha256(where.join("\n"))).slice(0, 16);
  const sample = JSON.stringify(value);
  // The first report's sample and version stay: a later sender can add to the count but not rewrite what the crash says.
  const known = await env.DB.prepare("UPDATE crashes SET last = ?, n = n + 1 WHERE sig = ?").bind(today, sig).run();
  if (!known.meta.changes) {
    const room = await env.DB.prepare("UPDATE counters SET n = n + 1 WHERE name = 'signatures' AND n < ?").bind(MAX_SIGNATURES).run();
    // Indexed (migration 0005), so finding the one to drop reads one row, not the table.
    const made = room.meta.changes ||
      (await env.DB.prepare("DELETE FROM crashes WHERE sig = (SELECT sig FROM crashes ORDER BY n, last, first LIMIT 1)").run()).meta.changes;
    if (!made) return json({ error: "full" }, 429, { "retry-after": "86400" });
    await env.DB.prepare("INSERT OR IGNORE INTO crashes (sig, first, last, n, app, sample) VALUES (?, ?, ?, 1, ?, ?)").bind(sig, today, today, value.app, sample).run();
  }
  return json({ ok: true, sig });
}

// Everything before today, built once a day: folds days the map no longer shows into totals, then reads the rest.
// The daily table holds at most 90 days x ~250 countries x 15 kinds, so this read is bounded however much is sent.
async function buildBase(env, today) {
  const since = day(89);
  await env.DB.batch([
    env.DB.prepare("INSERT INTO totals (country, kind, n) SELECT country, kind, SUM(n) FROM daily WHERE day < ? GROUP BY country, kind ON CONFLICT (country, kind) DO UPDATE SET n = n + excluded.n").bind(since),
    env.DB.prepare("DELETE FROM daily WHERE day < ?").bind(since),
    // Puts the signature count right if two reports of one new crash raced, or crashes were pruned by hand.
    env.DB.prepare("UPDATE counters SET n = (SELECT COUNT(*) FROM crashes) WHERE name = 'signatures'"),
  ]);
  const [recent, older] = await env.DB.batch([
    env.DB.prepare("SELECT day, country, kind, n FROM daily WHERE day < ?").bind(today),
    env.DB.prepare("SELECT country, kind, n FROM totals"),
  ]);
  const base = empty(today);
  for (const r of recent.results) tally(base, r);
  for (const { country, kind, n } of older.results) add(base.windows.all, country, kind, n);
  return base;
}

// Hourly: the day's base plus today's rows, and nothing else.
async function buildStats(env) {
  const today = day();
  const row = await env.DB.prepare("SELECT body FROM snapshot WHERE name = 'base'").first();
  let base = row && JSON.parse(row.body);
  if (base?.day !== today) {
    base = await buildBase(env, today);
    await env.DB.prepare("INSERT INTO snapshot (name, body) VALUES ('base', ?) ON CONFLICT (name) DO UPDATE SET body = excluded.body").bind(JSON.stringify(base)).run();
  }
  const { results } = await env.DB.prepare("SELECT day, country, kind, n FROM daily WHERE day = ?").bind(today).all();
  const macs = Object.fromEntries(results.filter((r) => r.kind === "macs").map((r) => [r.country, r.n]));
  for (const r of results) tally(base, r, (macs[r.country] ?? 0) >= FEW);
  const generated = new Date().toISOString().replace(/\.\d+Z$/, "Z");
  const { windows, daily } = base, { total, kinds, tripwires } = windows.all;
  return { v: 1, generated, total, kinds, tripwires, windows, daily };
}

function empty(today) {
  const zero = (names) => Object.fromEntries(names.map((k) => [k, 0]));
  const window = () => ({ total: 0, kinds: zero(KINDS), tripwires: { total: 0, types: zero(TRIPS) }, countries: {} });
  return {
    day: today,
    windows: { today: window(), "7d": window(), "30d": window(), all: window() },
    daily: Array.from({ length: 90 }, (_, i) => ({ day: new Date(Date.parse(today) - (89 - i) * 864e5).toISOString().slice(0, 10), total: 0, kinds: zero(KINDS), tripwires: 0 })),
  };
}

// A row is either a threat kind or "trip.<type>"; anything else in the table is ignored. `shown`: false adds it to the
// totals only, not to its country.
function add(w, country, kind, n, shown = true) {
  const trip = kind.startsWith("trip.") ? kind.slice(5) : null;
  if (trip ? !TRIPS.includes(trip) : !KINDS.includes(kind)) return;
  const c = shown ? (w.countries[country] ??= { total: 0, kinds: {} }) : { kinds: {}, tripwires: {} };
  if (trip) {
    w.tripwires.total += n;
    w.tripwires.types[trip] += n;
    c.tripwires = c.tripwires ?? {};
    c.tripwires[trip] = (c.tripwires[trip] ?? 0) + n;
  } else {
    w.total += n;
    w.kinds[kind] += n;
    c.total += n;
    c.kinds[kind] = (c.kinds[kind] ?? 0) + n;
  }
}

// One daily row into every window and day it belongs to. Day boundaries come from the base's own day.
function tally(s, { day: d, country, kind, n }, shown = true) {
  const ago = (Date.parse(s.day) - Date.parse(d)) / 864e5;
  const b = s.daily[89 - ago];
  if (b && KINDS.includes(kind)) { b.total += n; b.kinds[kind] += n; }
  if (b && kind.startsWith("trip.") && TRIPS.includes(kind.slice(5))) b.tripwires += n;
  if (ago === 0) add(s.windows.today, country, kind, n, shown);
  if (ago <= 6) add(s.windows["7d"], country, kind, n, shown);
  if (ago <= 29) add(s.windows["30d"], country, kind, n, shown);
  add(s.windows.all, country, kind, n, shown);
}

async function buildCrashes(env) {
  const { results } = await env.DB.prepare("SELECT sig, first, last, n, app, sample FROM crashes ORDER BY first DESC, n DESC LIMIT 100").all();
  return { v: 1, crashes: results.map((r) => ({ ...r, sample: JSON.parse(r.sample) })) };
}

// GitHub starts scheduled workflows hours late, so after each hourly rebuild the Worker starts the threat map's own
// rebuild. Only with a GITHUB_TOKEN secret: a fine-grained token for GITHUB_REPO alone, with Actions read and write and
// nothing else. Without one, the workflow's own schedule still runs, late. The request carries nothing from any report.
async function rebuildMap(env) {
  if (!env.GITHUB_TOKEN) return;
  const res = await fetch(`https://api.github.com/repos/${env.GITHUB_REPO}/actions/workflows/threat-map.yml/dispatches`, {
    method: "POST",
    headers: { authorization: `Bearer ${env.GITHUB_TOKEN}`, accept: "application/vnd.github+json", "x-github-api-version": "2022-11-28", "user-agent": "deadfall-collector" },
    body: JSON.stringify({ ref: "main" }),
  });
  // Thrown after the rebuild is done, so an expired token only marks the hourly run failed in Cloudflare's dashboard.
  if (!res.ok) throw new Error(`starting the threat map: GitHub said HTTP ${res.status}`);
}

// Rebuilds what the GETs serve. Hourly, so the public numbers never show a single report arriving to the minute.
async function snapshot(env) {
  const put = (name, value) => env.DB.prepare("INSERT INTO snapshot (name, body) VALUES (?, ?) ON CONFLICT (name) DO UPDATE SET body = excluded.body").bind(name, JSON.stringify(value));
  await env.DB.batch([put("stats", await buildStats(env)), put("crashes", await buildCrashes(env))]);
}

// One row read per request, however big the tables grow.
const served = (name) => async (request, env) => {
  const read = () => env.DB.prepare("SELECT body FROM snapshot WHERE name = ?").bind(name).first();
  let row = await read();
  if (!row) { await snapshot(env); row = await read(); }      // only before the first hourly rebuild
  return new Response(row.body, { headers: { "content-type": "application/json", "x-content-type-options": "nosniff", "cache-control": "public, max-age=300" } });
};

const routes = {
  "POST /v1/register": postRegister,
  "POST /v1/catches": postCatches,
  "POST /v1/crash": postCrash,
  "GET /v1/stats": served("stats"),
  "GET /v1/crashes": served("crashes"),
};

export default {
  async fetch(request, env) {
    const route = `${request.method} ${new URL(request.url).pathname}`;
    if (route === "GET /v1/health") return json({ ok: true });
    const handler = routes[route];
    if (!handler) return json({ error: "not found" }, 404);
    try {
      const today = day();
      if (!(await env.LIMIT.limit({ key: await connection(request, env, today) })).success) return json({ error: "slow down" }, 429, { "retry-after": "60" });
      return await handler(request, env, today);
    } catch {
      return json({ error: "server error" }, 500);
    }
  },

  // Hourly: make tomorrow's salt, delete connection hashes from days that have ended (their salt is already gone from
  // KV) and IDs a year old, rebuild what the GETs serve, then start the threat map's rebuild.
  async scheduled(controller, env) {
    const today = day();
    await makeSalt(env, day(-1));
    await env.DB.batch([
      env.DB.prepare("DELETE FROM seen WHERE day < ?").bind(today),
      env.DB.prepare("DELETE FROM crashseen WHERE day < ?").bind(today),
      env.DB.prepare("DELETE FROM quota WHERE day < ?").bind(today),
      env.DB.prepare("DELETE FROM installs WHERE since < ?").bind(day(ID_DAYS)),
    ]);
    await snapshot(env);
    await rebuildMap(env);
  },
};
