// End-to-end test of the collector: a local Worker on a fresh local D1, driven over HTTP.
// Run from collector/: node test/e2e.mjs
import { spawn, execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { network } from "../src/index.js";

const port = 8700 + Math.floor(Math.random() * 200);
const base = `http://127.0.0.1:${port}`;
const state = mkdtempSync(join(tmpdir(), "deadfall-collector-"));
const wrangler = join("node_modules", ".bin", "wrangler");
const failures = [];
const check = (ok, what) => { if (!ok) failures.push(what); console.log(`${ok ? "ok  " : "FAIL"} ${what}`); };
const sql = (command) => JSON.parse(execFileSync(wrangler, ["d1", "execute", "deadfall-collector", "--local", "--persist-to", state, "--json", "--command", command],
  { encoding: "utf8", env: { ...process.env, CI: "1" } })).at(-1).results;

// IPv6 counts by its /64; IPv4, mapped or not, by its address.
check(network("2001:db8:1:2:3:4:5:6") === "2001:0db8:0001:0002::/64" && network("2001:DB8:1:2::9") === "2001:0db8:0001:0002::/64" &&
  network("2001:db8::1") === "2001:0db8:0000:0000::/64" && network("fe80::1%en0") === "fe80:0000:0000:0000::/64" &&
  network("::ffff:203.0.113.9") === "203.0.113.9" && network("203.0.113.9") === "203.0.113.9" && network("::ffff:203.0.113.10") !== network("::ffff:203.0.113.9"),
  "a connection is its IPv4 address or its IPv6 /64");

execFileSync(wrangler, ["d1", "migrations", "apply", "deadfall-collector", "--local", "--persist-to", state], { stdio: "pipe", env: { ...process.env, CI: "1" } });
const dev = spawn(wrangler, ["dev", "--local", "--port", String(port), "--ip", "127.0.0.1", "--persist-to", state, "--test-scheduled"], { stdio: "pipe" });
let log = "";
dev.stdout.on("data", (d) => (log += d));
dev.stderr.on("data", (d) => (log += d));

const call = async (path, { ip = "198.51.100.1", body, raw, method = body || raw ? "POST" : "GET", headers = {} } = {}) => {
  const res = await fetch(base + path, { method, headers: { "cf-connecting-ip": ip, "content-type": "application/json", ...headers }, body: raw ?? (body && JSON.stringify(body)) });
  const text = await res.text();
  let json; try { json = JSON.parse(text); } catch {}
  return { status: res.status, json, text };
};

const KINDS = ["stealer", "ransomware", "dropper", "miner", "clipper", "spyware", "persistence", "malware", "tamper"];
const TRIPS = ["browser", "wallet", "devkey", "messaging", "custom", "guarded"];
const crashReport = (frames = ["deadfalld Engine.onExec(_:_:script:cwd:by:) + 412", "libsystem_kernel.dylib", "deadfalld main + 88"]) =>
  ({ v: 1, app: "0.9.0", os: "26.2", arch: "arm64", process: "deadfalld", exception: "EXC_BAD_ACCESS (SIGSEGV)", frames });

try {
  for (let i = 0; ; i++) {
    try { if ((await fetch(base + "/v1/health")).ok) break; } catch {}
    if (i > 120) throw new Error("the local Worker never came up:\n" + log);
    await new Promise((r) => setTimeout(r, 500));
  }

  check((await call("/v1/health")).json?.ok === true, "health check answers");
  check((await call("/nope")).status === 404, "unknown path is 404");
  check((await call("/v1/catches")).status === 404, "GET on a POST-only path is 404");
  const before = (await call("/v1/stats", { ip: "198.51.100.97" })).json;
  check(before?.total === 0, "stats start at zero");

  // What the test sends, so the expected totals are computed here, not copied from the Worker.
  const sent = [
    { ip: "198.51.100.1", counts: { stealer: 2, malware: 1 }, tripwires: { wallet: 1, browser: 1 } },
    { ip: "198.51.100.2", counts: { ransomware: 1, stealer: 50 }, tripwires: { guarded: 3, wallet: 2 } },
    { ip: "198.51.100.3", counts: { tamper: 3 } },
    { ip: "2001:db8:1:2::1", counts: { dropper: 4 } },
    { ip: "2001:db8:1:3::1", counts: { miner: 2 } },
  ];
  for (const { ip, counts, tripwires } of sent)
    check((await call("/v1/catches", { ip, body: { v: 1, app: "0.9.0", counts, ...(tripwires && { tripwires }) } })).json?.counted === true, `first report from ${ip} counts`);
  const again = await call("/v1/catches", { ip: sent[0].ip, body: { v: 1, app: "0.9.0", counts: { miner: 9 } } });
  check(again.status === 200 && again.json?.counted === false, "a second report from the same connection on the same day doesn't count");
  const sameNet = await call("/v1/catches", { ip: "2001:db8:1:2:ffff::9", body: { v: 1, app: "0.9.0", counts: { miner: 9 } } });
  check(sameNet.json?.counted === false, "another address in the same IPv6 /64 doesn't count again");

  const bad = [
    ["not JSON", "{oops"],
    ["wrong version", JSON.stringify({ v: 2, app: "0.9.0", counts: { stealer: 1 } })],
    ["extra key", JSON.stringify({ v: 1, app: "0.9.0", counts: { stealer: 1 }, user: "x" })],
    ["unknown kind", JSON.stringify({ v: 1, app: "0.9.0", counts: { keylogger: 1 } })],
    ["count over 50", JSON.stringify({ v: 1, app: "0.9.0", counts: { stealer: 51 } })],
    ["zero count", JSON.stringify({ v: 1, app: "0.9.0", counts: { stealer: 0 } })],
    ["fractional count", JSON.stringify({ v: 1, app: "0.9.0", counts: { stealer: 1.5 } })],
    ["empty counts", JSON.stringify({ v: 1, app: "0.9.0", counts: {} })],
    ["bad version string", JSON.stringify({ v: 1, app: "0.9.0; rm", counts: { stealer: 1 } })],
    ["__proto__ key", '{"v":1,"app":"0.9.0","counts":{"__proto__":1}}'],
    ["an unknown tripwire type", JSON.stringify({ v: 1, app: "0.9.0", counts: { stealer: 1 }, tripwires: { keychain: 1 } })],
    ["empty tripwires", JSON.stringify({ v: 1, app: "0.9.0", counts: { stealer: 1 }, tripwires: {} })],
    ["a tripwire count over 50", JSON.stringify({ v: 1, app: "0.9.0", counts: { stealer: 1 }, tripwires: { wallet: 51 } })],
    ["a threat kind used as a tripwire type", JSON.stringify({ v: 1, app: "0.9.0", counts: { stealer: 1 }, tripwires: { stealer: 1 } })],
    ["a tripwire type used as a threat kind", JSON.stringify({ v: 1, app: "0.9.0", counts: { wallet: 1 } })],
    ["a stored-name smuggled in", JSON.stringify({ v: 1, app: "0.9.0", counts: { "trip.wallet": 1 } })],
  ];
  for (const [i, [what, raw]] of bad.entries()) {
    const r = await call("/v1/catches", { ip: `203.0.113.${i + 1}`, raw });
    check(r.status === 400, `threat counts reject ${what} (${r.status})`);
  }
  const big = await call("/v1/catches", { ip: "203.0.113.50", raw: JSON.stringify({ v: 1, app: "0.9.0", counts: { stealer: 1 }, pad: "x".repeat(3000) }) });
  check(big.status === 413, `threat counts reject an oversized body (${big.status})`);

  const c1 = await call("/v1/crash", { ip: "192.0.2.1", body: crashReport() });
  const c2 = await call("/v1/crash", { ip: "192.0.2.2", body: { ...crashReport(), app: "0.9.1", frames: crashReport().frames.map((f) => f.replace("+ 412", "+ 999")) } });
  check(c1.json?.ok && /^[0-9a-f]{16}$/.test(c1.json.sig), "a stripped crash report is accepted");
  check(c1.json?.sig === c2.json?.sig, "the same crash at a different offset groups under one signature");
  const crashBad = [
    ["a user path", crashReport(["deadfalld /Users/jdoe/x + 1"])],
    ["a URL", crashReport(["deadfalld main + 1", "see https://evil.example"])],
    ["no Deadfall frame", crashReport(["libsystem_kernel.dylib", "libdyld.dylib"])],
    ["a non-ASCII symbol", crashReport(["deadfalld café + 1"])],
    ["too many frames", crashReport(Array(41).fill("deadfalld main + 1"))],
    ["another process", { ...crashReport(), process: "Safari" }],
    ["an extra key", { ...crashReport(), serial: "C02XXXXX" }],
    ["an OS build number", { ...crashReport(), os: "26.2 (25C56)" }],
  ];
  for (const [i, [what, body]] of crashBad.entries()) {
    const r = await call("/v1/crash", { ip: `192.0.2.${i + 10}`, body });
    check(r.status === 400, `crash reports reject ${what} (${r.status})`);
  }
  const crashBig = await call("/v1/crash", { ip: "192.0.2.60", body: crashReport(Array(40).fill("deadfalld " + "a".repeat(189))) });
  check(crashBig.status === 200, `a crash report just under the limits is accepted (${crashBig.status})`);
  const crashHuge = await call("/v1/crash", { ip: "192.0.2.61", raw: JSON.stringify(crashReport()) + " ".repeat(17000) });
  check(crashHuge.status === 413, `crash reports reject an oversized body (${crashHuge.status})`);
  const burst = [];
  for (let i = 0; i < 6; i++) burst.push((await call("/v1/crash", { ip: "192.0.2.99", body: crashReport(["deadfalld burst + 1"]) })).status);
  check(burst.slice(0, 5).every((s) => s === 200) && burst[5] === 429, `one connection gets five crash reports a day (${burst})`);
  const [{ sigs, counted }] = sql("SELECT (SELECT COUNT(*) FROM crashes) AS sigs, (SELECT n FROM counters WHERE name = 'signatures') AS counted");
  check(sigs === counted && sigs === 3, `the signature counter matches the crashes kept (${counted} counted, ${sigs} kept)`);

  const stale = (await call("/v1/stats", { ip: "198.51.100.96" })).json;
  check(stale?.total === 0, `public numbers don't move between hourly rebuilds (${stale?.total})`);
  check((await fetch(base + "/__scheduled")).ok, "the hourly rebuild runs");

  // Expected totals, measured from what was sent.
  const want = Object.fromEntries(KINDS.map((k) => [k, 0]));
  for (const { counts } of sent) for (const [k, n] of Object.entries(counts)) want[k] += n;
  const wantTotal = Object.values(want).reduce((a, b) => a + b, 0);
  const wantTrips = Object.fromEntries(TRIPS.map((t) => [t, 0]));
  for (const { tripwires = {} } of sent) for (const [t, n] of Object.entries(tripwires)) wantTrips[t] += n;
  const wantTripTotal = Object.values(wantTrips).reduce((a, b) => a + b, 0);
  const stats = (await call("/v1/stats", { ip: "198.51.100.99" })).json;
  const shape = (w) => w && Number.isInteger(w.total) && KINDS.every((k) => Number.isInteger(w.kinds?.[k])) && Object.keys(w.kinds).length === 9 && typeof w.countries === "object";
  check(stats?.v === 1 && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(stats.generated), "stats carry version and time generated");
  check(["today", "7d", "30d", "all"].every((w) => shape(stats.windows?.[w])), "stats have all four windows in the agreed shape");
  check(stats.total === wantTotal && KINDS.every((k) => stats.kinds[k] === want[k]), `all-time totals match what was sent (${stats.total} vs ${wantTotal})`);
  check(["today", "7d", "30d"].every((w) => stats.windows[w].total === wantTotal), "today, 7 and 30 days include today's reports");
  const tripsOk = (t) => t?.total === wantTripTotal && Object.keys(t.types).length === 6 && TRIPS.every((k) => t.types[k] === wantTrips[k]);
  check(tripsOk(stats.tripwires) && ["today", "7d", "30d", "all"].every((w) => tripsOk(stats.windows[w].tripwires)),
    `tripwires sprung, by type, match what was sent (${stats.tripwires?.total} vs ${wantTripTotal})`);
  check(Object.values(stats.windows.today.countries).every((c) => !c.tripwires || Object.values(c.tripwires).every((n) => n > 0)) &&
    Object.values(stats.windows.today.countries).reduce((a, c) => a + Object.values(c.tripwires ?? {}).reduce((x, y) => x + y, 0), 0) === wantTripTotal,
    "per-country tripwires add up and hold only non-zero types");
  check(stats.daily.at(-1).tripwires === wantTripTotal && stats.daily.slice(0, -1).every((d) => d.tripwires === 0), "daily carries a tripwire total");
  const countries = Object.entries(stats.windows.today.countries);
  check(countries.length >= 1 && countries.every(([cc, c]) => /^[A-Z][A-Z0-9]$/.test(cc) && c.total === Object.values(c.kinds).reduce((a, b) => a + b, 0) && Object.values(c.kinds).every((n) => n > 0)),
    `countries are two-letter codes whose kinds add up (${countries.map(([cc]) => cc)})`);
  check(stats.daily?.length === 90 && stats.daily.at(-1).total === wantTotal && stats.daily.slice(0, -1).every((d) => d.total === 0) &&
    stats.daily.every((d, i) => i === 0 || Date.parse(d.day) - Date.parse(stats.daily[i - 1].day) === 864e5),
    "daily covers 90 consecutive days, oldest first, today last");

  const crashes = (await call("/v1/crashes", { ip: "198.51.100.98" })).json;
  const ours = crashes?.crashes?.find((c) => c.sig === c1.json?.sig);
  check(ours?.n === 2 && ours.app === "0.9.1" && /^\d{4}-\d\d-\d\d$/.test(ours.first) && ours.sample?.process === "deadfalld", "crash list shows the grouped crash, its count, latest version and day only");

  let limited = 0;
  for (let i = 0; i < 15; i++) if ((await call("/v1/stats", { ip: "198.51.100.200" })).status === 429) limited++;
  check(limited > 0, `one connection hammering the collector gets slowed down (${limited} of 15 refused)`);
  check((await call("/v1/stats", { ip: "198.51.100.201" })).status === 200, "a different connection isn't affected");

  // Nothing in storage may hold an IP address. Positive control first: the same scan must find a string we know is stored.
  const files = [];
  const walk = (d) => { for (const f of readdirSync(d)) { const p = join(d, f); statSync(p).isDirectory() ? walk(p) : files.push(p); } };
  walk(state);
  const stored = files.map((f) => readFileSync(f).toString("latin1")).join("\n");
  check(stored.includes("Engine.onExec"), "storage scan can see stored text (positive control)");
  // The test's connections came from these documentation ranges (127.0.0.1 is only the local server's own address).
  const ips = ["198.51.100.", "203.0.113.", "192.0.2.", "2001:db8", "2001:0db8"].filter((ip) => stored.includes(ip));
  check(ips.length === 0, `no IP address is stored (${ips.join(", ") || "none found"})`);

  // The salt: never in D1 (its Time Travel keeps history), only in KV, set to expire just after the day ends.
  const tables = sql("SELECT name FROM sqlite_master WHERE type = 'table'").map((r) => r.name);
  check(!tables.includes("salt") && !/"v":"[0-9a-f]{64}"/.test(stored.replace(/\s/g, "")), `the database holds no salt (${tables.join(", ")})`);
  const keys = JSON.parse(execFileSync(wrangler, ["kv", "key", "list", "--binding", "SALT", "--local", "--persist-to", state], { encoding: "utf8", env: { ...process.env, CI: "1" } }));
  const today = new Date().toISOString().slice(0, 10), yesterday = new Date(Date.now() - 864e5).toISOString().slice(0, 10);
  const tomorrow = new Date(Date.now() + 864e5).toISOString().slice(0, 10);
  const ends = (d) => Date.parse(d + "T00:00:00Z") / 1000 + 86460;
  check(keys.length === 2 && keys.every((k) => [today, tomorrow].includes(k.name) && k.expiration === ends(k.name)),
    `today's and tomorrow's salts sit in KV, each expiring a minute after its day ends (${JSON.stringify(keys)})`);

  // A connection's crash reports and its threat counts are kept under different hashes.
  check((await call("/v1/crash", { ip: sent[0].ip, body: crashReport() })).status === 200, "a Mac that sent counts can send a crash report");
  const [link] = sql("SELECT (SELECT COUNT(*) FROM seen) AS seen, (SELECT COUNT(*) FROM crashseen) AS crashseen, (SELECT COUNT(*) FROM seen JOIN crashseen USING (day, h)) AS shared");
  check(link.seen > 0 && link.crashseen > 0 && link.shared === 0, `crash reports can't be matched to counts by hash (${JSON.stringify(link)})`);
  // Nor by hashing one into the other, which anyone holding the database could do without the day's salt.
  const seenH = sql("SELECT h FROM seen").map((r) => r.h), crashH = new Set(sql("SELECT h FROM crashseen").map((r) => r.h));
  check(!seenH.some((h) => crashH.has(createHash("sha256").update("crash:" + h).digest("hex"))),
    "nor by hashing a count's hash, as the crash hash once was");

  sql("UPDATE seen SET day = '2000-01-01'; UPDATE crashseen SET day = '2000-01-01';");
  await fetch(base + "/__scheduled");
  const [left] = sql("SELECT (SELECT COUNT(*) FROM seen) AS seen, (SELECT COUNT(*) FROM crashseen) AS crashseen, (SELECT SUM(n) FROM daily) AS tallies");
  check(left.seen === 0 && left.crashseen === 0 && left.tallies === wantTotal + wantTripTotal, `a past day's connection hashes are deleted, tallies kept (${JSON.stringify(left)})`);

  // The hourly rebuild reads only today's rows; everything older comes from a base built once a day.
  sql(`INSERT INTO daily (day, country, kind, n) VALUES ('${yesterday}', 'DE', 'stealer', 7), ('${yesterday}', 'DE', 'trip.wallet', 2), ('2000-01-01', 'FR', 'malware', 11)`);
  await fetch(base + "/__scheduled");
  const hourly = (await call("/v1/stats", { ip: "198.51.100.95" })).json;
  check(hourly.total === wantTotal, `the hourly rebuild doesn't re-read past days (${hourly.total} vs ${wantTotal})`);
  sql("DELETE FROM snapshot WHERE name = 'base'");
  await fetch(base + "/__scheduled");
  const rebuilt = (await call("/v1/stats", { ip: "198.51.100.94" })).json;
  const [kept] = sql("SELECT (SELECT COUNT(*) FROM daily WHERE day < '2001-01-01') AS old, (SELECT n FROM totals WHERE country = 'FR' AND kind = 'malware') AS folded");
  check(rebuilt.total === wantTotal + 18 && rebuilt.windows.all.countries.FR?.kinds.malware === 11 && rebuilt.windows["30d"].countries.FR === undefined &&
    rebuilt.windows["7d"].kinds.stealer === want.stealer + 7 && rebuilt.windows["7d"].tripwires.types.wallet === wantTrips.wallet + 2 &&
    rebuilt.windows.today.total === wantTotal && rebuilt.daily.at(-2).day === yesterday && rebuilt.daily.at(-2).total === 7 && rebuilt.daily.at(-2).tripwires === 2,
    `the daily base counts past days in the right windows (${rebuilt.total})`);
  check(kept.old === 0 && kept.folded === 11, `days older than 90 fold into totals (${JSON.stringify(kept)})`);
  sql("DELETE FROM snapshot WHERE name = 'base'");
  await fetch(base + "/__scheduled");
  check((await call("/v1/stats", { ip: "198.51.100.93" })).json.total === wantTotal + 18, "folding twice doesn't count twice");
} catch (e) {
  failures.push(String(e));
  console.log("FAIL " + e);
} finally {
  dev.kill("SIGTERM");
  if (process.env.KEEP_STATE) console.log("state kept in " + state); else rmSync(state, { recursive: true, force: true });
}

if (failures.length) { console.log(`\n${failures.length} failed`); process.exit(1); }
console.log("\nCOLLECTOR E2E PASSED");
process.exit(0);
