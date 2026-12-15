// Turns the collector's numbers into the threat map's data and the README badge, and opens an issue per new crash.
//   node .github/scripts/stats.mjs site <out-dir>   copy site/ to <out-dir> with fresh data/stats.json and badge.json
//   node .github/scripts/stats.mjs issues           open GitHub issues for crash signatures that don't have one
//   node .github/scripts/stats.mjs --selftest
// Needs COLLECTOR_URL; issues also needs GH_TOKEN and GH_REPO. Everything from the collector is untrusted input.
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const KINDS = ["stealer", "ransomware", "dropper", "miner", "clipper", "spyware", "persistence", "malware", "tamper"];
const TRIPS = ["browser", "wallet", "devkey", "messaging", "custom", "guarded"];
// Anyone can send a crash report, so forged ones can make junk issues: at most 3 a run, and none while 10 are open.
const MAX_NEW_ISSUES = 3, MAX_OPEN_ISSUES = 10;

const fail = (why) => { throw new Error(why); };
const isCount = (n) => Number.isInteger(n) && n >= 0;

export function checkStats(s) {
  const named = (names) => (k, all) => k && typeof k === "object" && Object.entries(k).every(([name, n]) => names.includes(name) && isCount(n)) && (!all || names.every((name) => isCount(k[name])));
  const kinds = named(KINDS), types = named(TRIPS);
  const trips = (t) => t && isCount(t.total) && types(t.types, true) && t.total === TRIPS.reduce((a, k) => a + t.types[k], 0);
  const window = (w) => w && isCount(w.total) && kinds(w.kinds, true) && trips(w.tripwires) && w.countries && typeof w.countries === "object" &&
    Object.entries(w.countries).every(([cc, c]) => /^[A-Z][A-Z0-9]$/.test(cc) && isCount(c.total) && kinds(c.kinds, false) && (c.tripwires === undefined || types(c.tripwires, false)));
  if (s?.v !== 1) fail("stats: unknown version");
  if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(s.generated ?? "")) fail("stats: bad generated time");
  if (!isCount(s.total) || !kinds(s.kinds, true) || !trips(s.tripwires)) fail("stats: bad totals");
  if (!["today", "7d", "30d", "all"].every((w) => window(s.windows?.[w]))) fail("stats: bad windows");
  if (s.windows.all.total !== s.total || s.windows.all.tripwires.total !== s.tripwires.total) fail("stats: totals disagree with the all-time window");
  if (!Array.isArray(s.daily) || s.daily.length !== 90 || !s.daily.every((d) => /^\d{4}-\d\d-\d\d$/.test(d.day) && isCount(d.total) && kinds(d.kinds, true) && isCount(d.tripwires))) fail("stats: bad daily");
  return s;
}

export function badge(total, label = "threats caught worldwide") {
  return { schemaVersion: 1, label, message: total.toLocaleString("en-US"), color: "B23A2E", cacheSeconds: 3600 };
}

async function get(path) {
  const base = process.env.COLLECTOR_URL ?? fail("COLLECTOR_URL is not set");
  const res = await fetch(new URL(path, base), { headers: { "user-agent": "deadfall-threat-map" }, signal: AbortSignal.timeout(20_000) });
  if (!res.ok) fail(`${path}: HTTP ${res.status}`);
  return res.json();
}

function writeSite(stats, out) {
  rmSync(out, { recursive: true, force: true });
  cpSync("site", out, { recursive: true, filter: (src) => !/(^|\/)site\/tools(\/|$)/.test(src) });
  mkdirSync(join(out, "data"), { recursive: true });
  writeFileSync(join(out, "data", "stats.json"), JSON.stringify(stats));
  writeFileSync(join(out, "badge.json"), JSON.stringify(badge(stats.total)));
  writeFileSync(join(out, "badge-tripwires.json"), JSON.stringify(badge(stats.tripwires.total, "tripwires sprung worldwide")));
}

// A fence longer than any run of backticks in the report, so its text can't break out into Markdown.
function fenced(text) {
  const longest = Math.max(0, ...[...text.matchAll(/`+/g)].map((m) => m[0].length));
  const fence = "`".repeat(Math.max(3, longest + 1));
  return `${fence}json\n${text}\n${fence}`;
}

// Only what the collector itself accepts, so a collector that lies (or one taken over) can't put anything else in an issue.
// Keep in step with crash() in collector/src/index.js.
export function crashOk(c) {
  const text = (t, max) => typeof t === "string" && t.length >= 1 && t.length <= max && /^[\x20-\x7E]+$/.test(t) && !t.includes("/");
  const date = (d) => typeof d === "string" && /^\d{4}-\d\d-\d\d$/.test(d);
  const s = c?.sample;
  return !!c && /^[0-9a-f]{16}$/.test(c.sig) && isCount(c.n) && c.n >= 1 && date(c.first) && date(c.last) &&
    typeof c.app === "string" && /^\d{1,4}\.\d{1,4}\.\d{1,4}$/.test(c.app) && !!s && typeof s === "object" &&
    (s.process === "Deadfall" || s.process === "deadfalld") && text(s.exception, 120) &&
    Array.isArray(s.frames) && s.frames.length >= 1 && s.frames.length <= 40 && s.frames.every((f) => text(f, 200));
}

export function issueFor(c, repo) {
  const s = c.sample;
  const exception = String(s.exception).replace(/[@#`\[\]<>]/g, "");
  return {
    title: `${s.process} crashed: ${exception} [${c.sig}]`,
    labels: ["crash"],
    body: [
      `Deadfall's opt-in crash reports picked this up: ${c.n} report${c.n === 1 ? "" : "s"}, first on ${c.first}, latest on ${c.last}, latest from Deadfall ${c.app}.`,
      "",
      fenced(JSON.stringify(s, null, 2)),
      "",
      `Grouped under signature \`${c.sig}\`. [What a crash report contains](https://github.com/${repo}/blob/main/docs/privacy.md#send-crash-reports).`,
    ].join("\n"),
  };
}

async function github(method, path, body) {
  const res = await fetch(`https://api.github.com${path}`, {
    method,
    headers: { authorization: `Bearer ${process.env.GH_TOKEN}`, accept: "application/vnd.github+json", "x-github-api-version": "2022-11-28", "user-agent": "deadfall-threat-map" },
    body: body && JSON.stringify(body),
  });
  if (!res.ok && !(method === "POST" && path.endsWith("/labels") && res.status === 422)) fail(`GitHub ${method} ${path}: HTTP ${res.status}`);
  return res.status === 204 ? null : res.json();
}

async function openIssues() {
  const repo = process.env.GH_REPO ?? fail("GH_REPO is not set");
  if (!/^[\w.-]+\/[\w.-]+$/.test(repo)) fail("GH_REPO is malformed");
  const { crashes } = await get("/v1/crashes");
  const valid = crashes.filter(crashOk);
  await github("POST", `/repos/${repo}/labels`, { name: "crash", color: "B23A2E", description: "Reported by Deadfall's opt-in crash reports" });
  const known = new Set();
  let open = 0;
  for (let page = 1; page <= 10; page++) {
    const batch = await github("GET", `/repos/${repo}/issues?labels=crash&state=all&per_page=100&page=${page}`);
    for (const i of batch) {
      for (const m of i.title.matchAll(/\[([0-9a-f]{16})\]/g)) known.add(m[1]);
      if (i.state === "open" && !i.pull_request) open++;
    }
    if (batch.length < 100) break;
  }
  const fresh = valid.filter((c) => !known.has(c.sig));
  const room = Math.max(0, Math.min(MAX_NEW_ISSUES, MAX_OPEN_ISSUES - open));
  for (const c of fresh.slice(0, room)) {
    const issue = await github("POST", `/repos/${repo}/issues`, issueFor(c, repo));
    console.log(`opened #${issue.number} for ${c.sig}`);
  }
  console.log(`${valid.length} crash signatures, ${fresh.length} new, ${open} open, ${Math.min(fresh.length, room)} opened`);
}

function selftest() {
  const zero = () => Object.fromEntries(KINDS.map((k) => [k, 0]));
  const day = (i) => new Date(Date.UTC(2026, 0, 1) + i * 864e5).toISOString().slice(0, 10);
  const tz = Object.fromEntries(TRIPS.map((t) => [t, 0]));
  const tw = { total: 4321, types: { ...tz, wallet: 4000, guarded: 321 } };
  const w = { total: 1234567, kinds: { ...zero(), stealer: 1234567 }, tripwires: tw, countries: { US: { total: 1234567, kinds: { stealer: 1234567 }, tripwires: { wallet: 4000, guarded: 321 } } } };
  const good = { v: 1, generated: "2026-12-11T03:00:00Z", total: 1234567, kinds: w.kinds, tripwires: tw, windows: { today: w, "7d": w, "30d": w, all: w },
    daily: Array.from({ length: 90 }, (_, i) => ({ day: day(i), total: 0, kinds: zero(), tripwires: 0 })) };
  const failures = [];
  const check = (ok, what) => { if (!ok) failures.push(what); };
  const rejects = (s) => { try { checkStats(s); return false; } catch { return true; } };

  check(!rejects(good), "accepts well-formed stats");
  check(rejects({ ...good, v: 2 }), "rejects an unknown version");
  check(rejects({ ...good, total: -1 }), "rejects a negative total");
  check(rejects({ ...good, kinds: { ...good.kinds, keylogger: 1 } }), "rejects an unknown kind");
  check(rejects({ ...good, daily: good.daily.slice(1) }), "rejects a short daily series");
  check(rejects({ ...good, windows: { ...good.windows, today: { ...w, countries: { "<b>": { total: 1, kinds: {} } } } } }), "rejects a malformed country code");
  check(rejects({ ...good, total: 5 }), "rejects a total that disagrees with all-time");
  check(rejects({ ...good, tripwires: { total: 1, types: { ...tz, keychain: 1 } } }), "rejects an unknown tripwire type");
  check(rejects({ ...good, tripwires: { total: 99, types: tw.types } }), "rejects a tripwire total that disagrees with its types");
  check(rejects({ ...good, daily: good.daily.map((d) => ({ ...d, tripwires: undefined })) }), "rejects daily entries without a tripwire total");

  const crash = { sig: "0123456789abcdef", n: 2, first: "2026-12-01", last: "2026-12-02", app: "0.9.1",
    sample: { v: 1, app: "0.9.1", os: "26.2", arch: "arm64", process: "deadfalld", exception: "EXC_BAD_ACCESS (SIGSEGV)", frames: ["deadfalld main + 8"] } };
  check(crashOk(crash), "takes a well-formed crash");
  for (const [what, bad] of [["a markdown link in the version", { ...crash, app: "[x](https://evil.example)" }], ["a day that isn't a date", { ...crash, first: "today @everyone" }],
    ["another program", { ...crash, sample: { ...crash.sample, process: "Safari" } }], ["a path in a frame", { ...crash, sample: { ...crash.sample, frames: ["/Users/me/x"] } }],
    ["a frame that isn't text", { ...crash, sample: { ...crash.sample, frames: [{}] } }], ["a long exception", { ...crash, sample: { ...crash.sample, exception: "x".repeat(121) } }]])
    check(!crashOk(bad), `skips a crash with ${what}`);

  const out = mkdtempSync(join(tmpdir(), "deadfall-site-"));
  writeSite(good, out);
  const b = JSON.parse(readFileSync(join(out, "badge.json"), "utf8"));
  check(b.schemaVersion === 1 && b.message === "1,234,567" && b.label === "threats caught worldwide", `badge is a valid shields endpoint (${JSON.stringify(b)})`);
  const tb = JSON.parse(readFileSync(join(out, "badge-tripwires.json"), "utf8"));
  check(tb.schemaVersion === 1 && tb.message === "4,321" && tb.label === "tripwires sprung worldwide", `tripwire badge is a valid shields endpoint (${JSON.stringify(tb)})`);
  check(JSON.parse(readFileSync(join(out, "data", "stats.json"), "utf8")).total === 1234567, "site gets the fresh stats");
  let tools = true; try { readFileSync(join(out, "tools", "check-site.mjs")); } catch { tools = false; }
  check(!tools, "site tools aren't published");
  rmSync(out, { recursive: true, force: true });

  const hostile = { sig: "0123456789abcdef", n: 2, first: "2026-12-10", last: "2026-12-11", app: "0.9.0",
    sample: { process: "deadfalld", exception: "EXC @someone [x](y) ``` <img>", frames: ["deadfalld ````\n# owned"] } };
  const issue = issueFor(hostile, "nicholaslegit-sys/deadfall");
  const fence = issue.body.match(/^(`{3,})json$/m)?.[1] ?? "";
  check(fence.length >= 5 && issue.body.trimEnd().split("\n").filter((l) => l === fence).length === 1, "a report's backticks can't close the code fence");
  check(!/[@\[\]<>`]/.test(issue.title.replace(/\[0123456789abcdef\]$/, "")), `issue titles drop mention and markup characters (${issue.title})`);
  check(issue.title.endsWith("[0123456789abcdef]"), "issue titles carry the signature for matching later");

  if (failures.length) { console.log(failures.map((f) => "FAIL " + f).join("\n")); process.exit(1); }
  console.log("STATS AND BADGE OK");
}

const [mode, out] = process.argv.slice(2);
if (mode === "--selftest") selftest();
else if (mode === "site" && out) writeSite(checkStats(await get("/v1/stats")), out);
else if (mode === "issues") await openIssues();
else { console.error("usage: stats.mjs site <out-dir> | issues | --selftest"); process.exit(2); }
