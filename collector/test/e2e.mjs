// End-to-end test of the collector: a local Worker on a fresh local D1, driven over HTTP.
// Run from collector/: node test/e2e.mjs
import { spawn, execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { network, zeroBits } from "../src/index.js";

const port = 8700 + Math.floor(Math.random() * 200);
const base = `http://127.0.0.1:${port}`;
const state = mkdtempSync(join(tmpdir(), "deadfall-collector-"));
const wrangler = join("node_modules", ".bin", "wrangler");
const failures = [];
const check = (ok, what) => { if (!ok) failures.push(what); console.log(`${ok ? "ok  " : "FAIL"} ${what}`); };
const sql = (command) => JSON.parse(execFileSync(wrangler, ["d1", "execute", "deadfall-collector", "--local", "--persist-to", state, "--json", "--command", command],
  { encoding: "utf8", env: { ...process.env, CI: "1" } })).at(-1).results;

// IPv6 counts by its /64 (new IDs by its /48); IPv4, mapped or not, by its address.
check(network("2001:db8:1:2:3:4:5:6") === "2001:0db8:0001:0002::/64" && network("2001:DB8:1:2::9") === "2001:0db8:0001:0002::/64" &&
  network("2001:db8::1") === "2001:0db8:0000:0000::/64" && network("fe80::1%en0") === "fe80:0000:0000:0000::/64" &&
  network("::ffff:203.0.113.9") === "203.0.113.9" && network("203.0.113.9") === "203.0.113.9" && network("::ffff:203.0.113.10") !== network("::ffff:203.0.113.9"),
  "a connection is its IPv4 address or its IPv6 /64");
check(network("2001:db8:1:2:3:4:5:6", 48) === "2001:0db8:0001::/48" && network("2001:db8:1:ffff::1", 48) === network("2001:db8:1:2::1", 48) &&
  network("2001:db8:2::1", 48) !== network("2001:db8:1::1", 48) && network("203.0.113.9", 48) === "203.0.113.9",
  "for new IDs, an IPv6 site is its /48");
check(zeroBits("000fff") === 12 && zeroBits("8000") === 0 && zeroBits("0000") === 16 && zeroBits("01") === 7 && zeroBits("3") === 2,
  "zero bits are counted from the top of the hash");
check(zeroBits(createHash("sha256").update("deadfall-register\n2026-12-13\n5eed15a777").digest("hex")) === 22, "the shared work vector the app's self-test also checks has 22 zero bits");

// The test asks for 8 bits of work instead of 22, so it doesn't spend minutes hashing.
const BITS = 8;
const sha = (s) => createHash("sha256").update(s).digest("hex");
const proof = (day, work) => sha(`deadfall-register\n${day}\n${work}`);
// The test's ID_STEP: every 1,000 IDs given out in a day, the next need one more bit.
const STEP = 1000;
// A nonce with at least `bits` zero bits, or (enough = false) fewer.
const solve = (day, enough = true, bits = BITS) => {
  for (let n = Math.floor(Math.random() * 2 ** 40); ; n++) { const w = n.toString(16); if ((zeroBits(proof(day, w)) >= bits) === enough) return w; }
};
const utcDay = () => new Date().toISOString().slice(0, 10);

execFileSync(wrangler, ["d1", "migrations", "apply", "deadfall-collector", "--local", "--persist-to", state], { stdio: "pipe", env: { ...process.env, CI: "1" } });
const dev = spawn(wrangler, ["dev", "--local", "--port", String(port), "--ip", "127.0.0.1", "--persist-to", state, "--test-scheduled", "--var", `WORK_BITS:${BITS}`, "--var", `ID_STEP:${STEP}`], { stdio: "pipe" });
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
  // A web page can send text/plain without asking first; JSON it can't. So only JSON is taken.
  for (const [what, type] of [["text/plain, as any web page can send", "text/plain"], ["no content type", ""], ["a form", "application/x-www-form-urlencoded"]]) {
    const r = await fetch(base + "/v1/crash", { method: "POST", headers: { "cf-connecting-ip": "192.0.2.200", ...(type && { "content-type": type }) }, body: JSON.stringify(crashReport()) });
    check(r.status === 415, `a report sent as ${what} is turned away (${r.status})`);
  }
  const before = (await call("/v1/stats", { ip: "198.51.100.97" })).json;
  check(before?.total === 0, "stats start at zero");

  // Anonymous IDs: a Mac shows today's work and gets a random ID. Every ID handed out is kept here, to look for in storage.
  const issued = [];
  const register = async (ip, body = { v: 1, day: utcDay(), work: solve(utcDay()) }) => {
    const r = await call("/v1/register", { ip, body });
    if (r.status === 201) issued.push(r.json.id);
    return r;
  };
  const idOf = async (ip) => { const r = await register(ip); if (r.status !== 201) throw new Error(`register from ${ip}: ${r.status} ${r.text}`); return r.json.id; };
  const first = await register("198.51.100.1");
  check(first.status === 201 && /^[0-9a-f]{32}$/.test(first.json?.id ?? ""), `a Mac that shows its work gets an anonymous ID (${first.status})`);
  const [idRow] = sql("SELECT COUNT(*) AS n, MAX(h) AS h, MAX(since) AS since FROM installs");
  check(idRow.n === 1 && idRow.h === sha(first.json.id) && idRow.since === utcDay(), `only the ID's hash and the day are kept (${JSON.stringify(idRow)})`);
  const work = solve(utcDay());
  const once = [(await register("198.51.100.30", { v: 1, day: utcDay(), work })).status, (await register("198.51.100.31", { v: 1, day: utcDay(), work })).status];
  check(once[0] === 201 && once[1] === 400, `one piece of work buys one ID (${once})`);
  const dayBefore = new Date(Date.now() - 864e5).toISOString().slice(0, 10);
  const regBad = [
    ["too little work", { v: 1, day: utcDay(), work: solve(utcDay(), false) }],
    ["another day's work", { v: 1, day: dayBefore, work: solve(dayBefore) }],
    ["an extra key", { v: 1, day: utcDay(), work: solve(utcDay()), serial: "C02XXXXX" }],
    ["a nonce over 16 characters", { v: 1, day: utcDay(), work: "1".repeat(17) }],
    ["an uppercase nonce", { v: 1, day: utcDay(), work: "ABC" }],
    ["another version", { v: 2, day: utcDay(), work: solve(utcDay()) }],
  ];
  for (const [i, [what, body]] of regBad.entries()) {
    const r = await register(`203.0.113.${100 + i}`, body);
    check(r.status === 400, `registration rejects ${what} (${r.status})`);
  }
  const regs = [];
  for (const ip of ["2001:db8:5:1::1", "2001:db8:5:2::2", "2001:db8:5:ffff:ffff::3", "2001:db8:5:3::4"]) regs.push((await register(ip)).status);
  check(regs.slice(0, 3).every((s) => s === 201) && regs[3] === 429, `one site gets three new IDs a day, however many /64s of its /48 it asks from (${regs})`);
  // A busy day costs more: after 2 x ID_STEP IDs, the next needs two more bits of work, and the answer says how many.
  const issuedSoFar = sql(`SELECT n FROM quota WHERE day = '${utcDay()}' AND h = 'ids'`)[0].n;
  sql(`UPDATE quota SET n = ${2 * STEP} WHERE h = 'ids'`);
  let cheap; do { cheap = solve(utcDay()); } while (zeroBits(proof(utcDay(), cheap)) >= BITS + 2);
  const busy = await register("198.51.100.41", { v: 1, day: utcDay(), work: cheap });
  check(busy.status === 400 && busy.json?.bits === BITS + 2, `on a busy day, the usual work isn't enough and the answer asks for more (${busy.status} ${busy.text})`);
  const paid = await register("198.51.100.42", { v: 1, day: utcDay(), work: solve(utcDay(), true, BITS + 2) });
  check(paid.status === 201, `the extra work buys the ID (${paid.status})`);
  // However busy, never more than six extra bits: the app gives up past 28, so asking more would lock every Mac out.
  sql(`UPDATE quota SET n = ${10 * STEP} WHERE h = 'ids'`);
  const capped = await register("198.51.100.43", { v: 1, day: utcDay(), work: solve(utcDay(), false, BITS + 6) });
  check(capped.status === 400 && capped.json?.bits === BITS + 6, `the work asked for stops at six extra bits (${capped.status} ${capped.text})`);
  sql(`UPDATE quota SET n = 20000 WHERE h = 'ids'`);
  const full = (await register("198.51.100.40", { v: 1, day: utcDay(), work: solve(utcDay(), true, BITS + 6) })).status;
  check(full === 429, `past 20,000 new IDs in a day, no more are given out, whatever the work (${full})`);
  sql(`UPDATE quota SET n = ${issuedSoFar} WHERE h = 'ids'`);

  // What the test sends, so the expected totals are computed here, not copied from the Worker.
  const report = (id, counts, tripwires) => ({ v: 2, id, app: "0.9.1", counts, ...(tripwires && { tripwires }) });
  const sent = [
    { ip: "198.51.100.1", id: first.json.id, counts: { stealer: 2, malware: 1 }, tripwires: { wallet: 1, browser: 1 } },
    { ip: "198.51.100.2", counts: { ransomware: 1, stealer: 50 }, tripwires: { guarded: 3, wallet: 2 } },
    { ip: "198.51.100.3", counts: { tamper: 3 } },
    { ip: "2001:db8:1:2::1", counts: { dropper: 4 } },
    { ip: "2001:db8:1:3::1", counts: { miner: 2 } },
  ];
  for (const s of sent) {
    s.id ??= await idOf(s.ip);
    check((await call("/v1/catches", { ip: s.ip, body: report(s.id, s.counts, s.tripwires) })).json?.counted === true, `first report from ${s.ip} counts`);
  }
  const again = await call("/v1/catches", { ip: "198.51.100.9", body: report(sent[0].id, { miner: 9 }) });
  check(again.status === 200 && again.json?.counted === false, "a second report with the same ID on the same day doesn't count, from any connection");
  const home = [];
  for (let i = 0; i < 6; i++) {
    const r = await call("/v1/catches", { ip: "198.51.100.77", body: report(await idOf(`198.51.100.${50 + i}`), { spyware: 1 }) });
    home.push(r.json?.counted ? "counted" : r.status);
  }
  check(home.slice(0, 5).every((s) => s === "counted") && home[5] === 429, `five Macs behind one connection count, a sixth waits for tomorrow (${home})`);
  sent.push({ ip: "198.51.100.77", counts: { spyware: 5 } });
  const old = await call("/v1/catches", { ip: "198.51.100.60", body: { v: 1, app: "0.9.0", counts: { stealer: 1 } } });
  check(old.status === 400, `a report without an ID, as Deadfall 0.9.0 sent, is turned away (${old.status})`);
  const stranger = await call("/v1/catches", { ip: "198.51.100.61", body: report("0".repeat(32), { stealer: 1 }) });
  check(stranger.status === 403, `an ID the collector never gave out is turned away (${stranger.status})`);
  // Sending an ID that already counted today, again and again, doesn't use up a shared address's five Macs.
  const shared = [];
  for (let i = 0; i < 6; i++) shared.push((await call("/v1/catches", { ip: "198.51.100.88", body: report(sent[0].id, { miner: 1 }) })).json?.counted);
  const neighbour = await call("/v1/catches", { ip: "198.51.100.88", body: report(await idOf("198.51.100.89"), { clipper: 1 }) });
  check(shared.every((c) => c === false) && neighbour.json?.counted === true, `a replayed ID can't crowd out the other Macs on its address (${shared}, ${neighbour.status})`);
  sent.push({ ip: "198.51.100.88", counts: { clipper: 1 } });
  // One IPv6 site (/48) counts twenty Macs a day, however many of its /64s they come from.
  const site = [];
  for (let i = 1; i <= 21; i++) {
    const r = await call("/v1/catches", { ip: `2001:db8:77:${i.toString(16)}::1`, body: report(await idOf(`100.64.7.${i}`), { persistence: 1 }) });
    site.push(r.json?.counted ? "counted" : r.status);
  }
  check(site.slice(0, 20).every((s) => s === "counted") && site[20] === 429, `one /48 counts twenty Macs a day (${site.filter((s) => s === "counted").length} counted, then ${site[20]})`);
  sent.push({ ip: "2001:db8:77::/48", counts: { persistence: 20 } });
  // A report adds at most ten of anything, and its tripwires stay within its stealer catches.
  const bigBefore = sql(`SELECT (SELECT IFNULL(SUM(n), 0) FROM daily WHERE kind = 'miner') AS miner, (SELECT IFNULL(SUM(n), 0) FROM daily WHERE kind LIKE 'trip.%') AS trips`)[0];
  const capped10 = await call("/v1/catches", { ip: "198.51.100.90", body: report(await idOf("198.51.100.91"), { stealer: 30, miner: 50 }, { wallet: 15, browser: 15 }) });
  check(capped10.json?.counted === true, `a report with big counts is taken (${capped10.status})`);
  const bigAfter = sql(`SELECT (SELECT IFNULL(SUM(n), 0) FROM daily WHERE kind = 'miner') AS miner, (SELECT IFNULL(SUM(n), 0) FROM daily WHERE kind LIKE 'trip.%') AS trips`)[0];
  check(bigAfter.miner - bigBefore.miner === 10 && bigAfter.trips - bigBefore.trips === 10,
    `a report adds at most ten of anything, tripwires within its stealer catches (${JSON.stringify([bigBefore, bigAfter])})`);
  sent.push({ ip: "198.51.100.90", counts: { stealer: 30, miner: 50 }, tripwires: { wallet: 15, browser: 15 } });

  const id = sent[2].id, r2 = (o) => JSON.stringify({ v: 2, id, app: "0.9.0", ...o });
  const bad = [
    ["not JSON", "{oops"],
    ["wrong version", JSON.stringify({ v: 3, id, app: "0.9.0", counts: { stealer: 1 } })],
    ["extra key", r2({ counts: { stealer: 1 }, user: "x" })],
    ["a malformed ID", JSON.stringify({ v: 2, id: "XYZ", app: "0.9.0", counts: { stealer: 1 } })],
    ["an ID that's a number", JSON.stringify({ v: 2, id: 12345, app: "0.9.0", counts: { stealer: 1 } })],
    ["unknown kind", r2({ counts: { keylogger: 1 } })],
    ["count over 50", r2({ counts: { stealer: 51 } })],
    ["10,000,000 stealers", r2({ counts: { stealer: 10000000 } })],
    ["zero count", r2({ counts: { stealer: 0 } })],
    ["fractional count", r2({ counts: { stealer: 1.5 } })],
    ["empty counts", r2({ counts: {} })],
    ["bad version string", JSON.stringify({ v: 2, id, app: "0.9.0; rm", counts: { stealer: 1 } })],
    ["__proto__ key", `{"v":2,"id":"${id}","app":"0.9.0","counts":{"__proto__":1}}`],
    ["an unknown tripwire type", r2({ counts: { stealer: 1 }, tripwires: { keychain: 1 } })],
    ["empty tripwires", r2({ counts: { stealer: 1 }, tripwires: {} })],
    ["a tripwire count over 50", r2({ counts: { stealer: 50 }, tripwires: { wallet: 51 } })],
    ["more tripwires than stealer catches", r2({ counts: { stealer: 2, malware: 9 }, tripwires: { wallet: 2, browser: 1 } })],
    ["tripwires without a stealer catch", r2({ counts: { malware: 3 }, tripwires: { wallet: 1 } })],
    ["a threat kind used as a tripwire type", r2({ counts: { stealer: 1 }, tripwires: { stealer: 1 } })],
    ["a tripwire type used as a threat kind", r2({ counts: { wallet: 1 } })],
    ["a stored-name smuggled in", r2({ counts: { "trip.wallet": 1 } })],
  ];
  for (const [i, [what, raw]] of bad.entries()) {
    const r = await call("/v1/catches", { ip: `203.0.113.${i + 1}`, raw });
    check(r.status === 400, `threat counts reject ${what} (${r.status})`);
  }
  const big = await call("/v1/catches", { ip: "203.0.113.50", raw: r2({ counts: { stealer: 1 }, pad: "x".repeat(3000) }) });
  check(big.status === 413, `threat counts reject an oversized body (${big.status})`);

  const c1 = await call("/v1/crash", { ip: "192.0.2.1", body: crashReport() });
  const c2 = await call("/v1/crash", { ip: "192.0.2.2", body: { ...crashReport(), app: "0.9.1", frames: crashReport().frames.map((f) => f.replace("+ 412", "+ 999")) } });
  check(c1.json?.ok && /^[0-9a-f]{16}$/.test(c1.json.sig), "a stripped crash report is accepted");
  check(c1.json?.sig === c2.json?.sig, "the same crash at a different offset groups under one signature");
  const c3 = await call("/v1/crash", { ip: "192.0.2.3", body: { ...crashReport(), exception: "EXC_BAD_ACCESS buy pills at example dot com" } });
  const [firstSample] = sql(`SELECT n, sample FROM crashes WHERE sig = '${c1.json?.sig}'`);
  check(c3.json?.sig === c1.json?.sig && firstSample?.n === 3 && JSON.parse(firstSample.sample).exception === "EXC_BAD_ACCESS (SIGSEGV)",
    `a later report adds to a crash's count but can't rewrite its sample (${firstSample?.n}, ${firstSample && JSON.parse(firstSample.sample).exception})`);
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
  // Full: a new crash takes the place of the longest-quiet one reported once; crashes reported twice stay.
  sql("UPDATE counters SET n = 2000 WHERE name = 'signatures'");
  const once1 = sql("SELECT sig FROM crashes WHERE n = 1").map((r) => r.sig);
  const fresh = await call("/v1/crash", { ip: "192.0.2.70", body: crashReport(["deadfalld brand new + 1"]) });
  const after = sql("SELECT sig, n FROM crashes");
  check(fresh.status === 200 && after.length === 3 && after.some((r) => r.sig === fresh.json.sig) && !after.some((r) => once1.includes(r.sig)) &&
    after.some((r) => r.sig === c1.json?.sig), `when full, a new crash replaces one reported only once (${fresh.status}, ${after.length} kept)`);
  // Full of crashes reported twice or more: still room, the least reported goes. Junk sent twice can't lock real ones out.
  sql(`UPDATE crashes SET n = n + 5`);
  sql(`UPDATE crashes SET n = 2 WHERE sig = '${fresh.json?.sig}'`);
  const roomy = await call("/v1/crash", { ip: "192.0.2.71", body: crashReport(["deadfalld another + 1"]) });
  const kept2 = sql("SELECT sig FROM crashes").map((r) => r.sig);
  check(roomy.status === 200 && kept2.length === 3 && kept2.includes(roomy.json?.sig) && !kept2.includes(fresh.json?.sig),
    `when full, a new crash always gets in, in place of the least reported (${roomy.status})`);
  sql(`UPDATE crashes SET n = n - 5 WHERE sig != '${roomy.json?.sig}'`);
  // A later sender adds to a crash's count but can't change the version it names.
  const c1Sig = c1.json?.sig, c1App = sql(`SELECT app FROM crashes WHERE sig = '${c1Sig}'`)[0]?.app;
  await call("/v1/crash", { ip: "192.0.2.72", body: { ...crashReport(), app: "9999.9999.9999" } });
  check(sql(`SELECT app FROM crashes WHERE sig = '${c1Sig}'`)[0]?.app === c1App, "a later report can't rewrite a crash's version");
  sql("UPDATE counters SET n = 3 WHERE name = 'signatures'");

  const stale = (await call("/v1/stats", { ip: "198.51.100.96" })).json;
  check(stale?.total === 0, `public numbers don't move between hourly rebuilds (${stale?.total})`);
  check((await fetch(base + "/__scheduled")).ok, "the hourly rebuild runs");

  // Expected totals, measured from what was sent.
  // As the collector counts them: at most 10 of each name per report, tripwires within the (capped) stealer catches.
  for (const s of sent) {
    let room = Math.min(s.counts.stealer ?? 0, 10);
    s.counts = Object.fromEntries(Object.entries(s.counts).map(([k, n]) => [k, s.ip.endsWith("/48") ? n : Math.min(n, 10)]));
    if (s.tripwires) s.tripwires = Object.fromEntries(Object.entries(s.tripwires).map(([t, n]) => { const m = Math.min(n, room); room -= m; return [t, m]; }).filter(([, n]) => n > 0));
  }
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
  check(ours?.n === 4 && ours.app === "0.9.0" && /^\d{4}-\d\d-\d\d$/.test(ours.first) && ours.sample?.process === "deadfalld", `crash list shows the grouped crash, its count, first version and day only (${ours?.n} ${ours?.app})`);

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
  check(issued.length >= 14 && issued.every((i) => !stored.includes(i)), `no anonymous ID is stored as itself (${issued.length} handed out)`);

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

  const [{ ids }] = sql("SELECT COUNT(*) AS ids FROM installs");
  sql(`UPDATE seen SET day = '2000-01-01'; UPDATE crashseen SET day = '2000-01-01'; UPDATE quota SET day = '2000-01-01'; UPDATE installs SET since = '2000-01-01' WHERE h = '${sha(sent[1].id)}';`);
  await fetch(base + "/__scheduled");
  const [left] = sql("SELECT (SELECT COUNT(*) FROM seen) AS seen, (SELECT COUNT(*) FROM crashseen) AS crashseen, (SELECT COUNT(*) FROM quota) AS quota, (SELECT COUNT(*) FROM installs) AS ids, (SELECT SUM(n) FROM daily WHERE kind != 'macs') AS tallies");
  check(left.seen === 0 && left.crashseen === 0 && left.quota === 0 && left.tallies === wantTotal + wantTripTotal, `a past day's connection hashes and allowances are deleted, tallies kept (${JSON.stringify(left)})`);
  const expired = await call("/v1/catches", { ip: "198.51.100.62", body: { v: 2, id: sent[1].id, app: "0.9.1", counts: { stealer: 1 } } });
  check(left.ids === ids - 1 && expired.status === 403, `an ID a year old is deleted, and its Mac must get a new one (${ids} → ${left.ids}, ${expired.status})`);
  check((await call("/v1/catches", { ip: "198.51.100.63", body: { v: 2, id: sent[2].id, app: "0.9.1", counts: { tamper: 1 } } })).json?.counted === true,
    "a new day: the same ID counts again");
  sql(`UPDATE daily SET n = n - 1 WHERE kind = 'tamper' AND day = '${utcDay()}'`);   // take it back out: the totals below don't include it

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
  // A country with fewer than three Macs today counts in the totals, but its own numbers wait for the day to end.
  sql(`INSERT INTO daily (day, country, kind, n) VALUES ('${today}', 'ZZ', 'stealer', 7), ('${today}', 'ZZ', 'macs', 2)`);
  await fetch(base + "/__scheduled");
  const few = (await call("/v1/stats", { ip: "198.51.100.92" })).json;
  check(few.windows.today.total === wantTotal + 7 && !few.windows.today.countries.ZZ && !few.windows.all.countries.ZZ,
    `today's numbers from a country with two Macs show in the totals only (${few.windows.today.total})`);
  sql(`UPDATE daily SET n = 3 WHERE country = 'ZZ' AND kind = 'macs'`);
  await fetch(base + "/__scheduled");
  check((await call("/v1/stats", { ip: "198.51.100.91" })).json.windows.today.countries.ZZ?.kinds.stealer === 7, "with a third Mac, the country shows");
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
