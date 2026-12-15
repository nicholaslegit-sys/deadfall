// Checks the threat map before it ships. Plain Node, no dependencies.
//   node site/tools/check-site.mjs
// Exits non-zero and lists what's wrong, or prints exactly "SITE OK".

import { readFileSync, readdirSync, statSync, existsSync } from "node:fs";
import { join, relative, resolve, sep, extname } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";

const SITE = fileURLToPath(new URL("..", import.meta.url));
const errors = [];
const fail = (m) => errors.push(m);
const rel = (p) => relative(SITE, p).split(sep).join("/");

function walk(dir) {
  return readdirSync(dir).flatMap((n) => {
    const p = join(dir, n);
    return statSync(p).isDirectory() ? walk(p) : [p];
  });
}
const files = walk(SITE);

// 1. index.html and everything it references are under site/.
const index = join(SITE, "index.html");
if (!existsSync(index)) fail("index.html is missing");
else {
  const html = readFileSync(index, "utf8");
  const refs = [...html.matchAll(/\b(?:src|href)\s*=\s*["']([^"']+)["']/gi)].map((m) => m[1]);
  const css = files.filter((f) => extname(f) === ".css");
  for (const f of css)
    for (const m of readFileSync(f, "utf8").matchAll(/url\(\s*["']?([^"')]+)["']?\s*\)/g))
      if (!m[1].startsWith("#") && !m[1].startsWith("data:") && !m[1].startsWith("var(")) refs.push(m[1]);
  for (const ref of refs) {
    if (/^(https?:|mailto:|#)/i.test(ref) || ref === "./" || ref === ".") continue;
    const path = resolve(SITE, decodeURIComponent(ref.split(/[?#]/)[0]));
    if (!path.startsWith(SITE)) fail(`reference leaves site/: ${ref}`);
    else if (!existsSync(path) || statSync(path).isDirectory()) fail(`referenced file is missing: ${ref}`);
  }
}

// 2. All JavaScript parses.
for (const f of files.filter((f) => /\.(m?js)$/.test(f))) {
  try {
    execFileSync(process.execPath, ["--check", f], { stdio: "pipe" });
  } catch (e) {
    fail(`${rel(f)} does not parse: ${String(e.stderr).trim().split("\n").slice(0, 4).join(" ")}`);
  }
}

// 3. Stats files match the collector's schema.
const KINDS = ["stealer", "ransomware", "dropper", "miner", "clipper", "spyware", "persistence", "malware", "tamper"];
const TRIPS = ["browser", "wallet", "devkey", "messaging", "custom", "guarded"];
const WINDOWS = ["today", "7d", "30d", "all"];
const isCount = (n) => Number.isInteger(n) && n >= 0;
const isObj = (o) => o && typeof o === "object" && !Array.isArray(o);
const sameKeys = (o, keys) => isObj(o) && Object.keys(o).length === keys.length && keys.every((k) => k in o);
const sum = (o) => Object.values(o).reduce((a, b) => a + b, 0);

function checkKinds(k, where) {
  if (!sameKeys(k, KINDS)) return fail(`${where}.kinds must have exactly the nine kinds`);
  for (const n of KINDS) if (!isCount(k[n])) fail(`${where}.kinds.${n} is not a count`);
}
function checkTrips(t, where) {
  if (!sameKeys(t, ["total", "types"])) return fail(`${where}.tripwires must have total and types`);
  if (!isCount(t.total)) fail(`${where}.tripwires.total is not a count`);
  if (!sameKeys(t.types, TRIPS)) return fail(`${where}.tripwires.types must have exactly the six types`);
  for (const n of TRIPS) if (!isCount(t.types[n])) fail(`${where}.tripwires.types.${n} is not a count`);
  if (sum(t.types) !== t.total) fail(`${where}.tripwires types don't add up to total`);
}
function checkStats(file) {
  let d;
  try { d = JSON.parse(readFileSync(join(SITE, file), "utf8")); }
  catch (e) { return fail(`${file}: ${e.message}`); }
  if (!sameKeys(d, ["v", "generated", "total", "kinds", "tripwires", "windows", "daily"])) return fail(`${file}: top-level keys must be v, generated, total, kinds, tripwires, windows, daily`);
  if (d.v !== 1) fail(`${file}: v must be 1`);
  if (typeof d.generated !== "string" || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(d.generated) || isNaN(Date.parse(d.generated)))
    fail(`${file}: generated must be an ISO time like 2026-12-11T03:00:00Z`);
  if (!isCount(d.total)) fail(`${file}: total is not a count`);
  checkKinds(d.kinds, file);
  if (isObj(d.kinds) && sum(d.kinds) !== d.total) fail(`${file}: kinds don't add up to total`);
  checkTrips(d.tripwires, file);
  if (!sameKeys(d.windows, WINDOWS)) fail(`${file}: windows must be today, 7d, 30d, all`);
  else for (const w of WINDOWS) {
    const win = d.windows[w], at = `${file} windows.${w}`;
    if (!sameKeys(win, ["total", "kinds", "tripwires", "countries"])) { fail(`${at}: keys must be total, kinds, tripwires, countries`); continue; }
    checkTrips(win.tripwires, at);
    if (!isCount(win.total)) fail(`${at}.total is not a count`);
    checkKinds(win.kinds, at);
    if (isObj(win.kinds) && sum(win.kinds) !== win.total) fail(`${at}: kinds don't add up to total`);
    if (!isObj(win.countries)) { fail(`${at}.countries is not an object`); continue; }
    for (const [cc, c] of Object.entries(win.countries)) {
      if (!/^([A-Z]{2}|T1)$/.test(cc)) fail(`${at}: bad country key ${cc}`);
      const keys = "tripwires" in c ? ["total", "kinds", "tripwires"] : ["total", "kinds"];
      if (!sameKeys(c, keys) || !isCount(c.total) || !isObj(c.kinds)) { fail(`${at}.countries.${cc}: needs total and kinds, and nothing but tripwires besides`); continue; }
      if ("tripwires" in c) {
        if (!isObj(c.tripwires) || !Object.keys(c.tripwires).length) fail(`${at}.countries.${cc}.tripwires must be left out when there are none`);
        else for (const [t, n] of Object.entries(c.tripwires)) {
          if (!TRIPS.includes(t)) fail(`${at}.countries.${cc}: unknown tripwire type ${t}`);
          if (!isCount(n) || n === 0) fail(`${at}.countries.${cc}.tripwires.${t} must be a non-zero count`);
        }
      }
      for (const [k, n] of Object.entries(c.kinds)) {
        if (!KINDS.includes(k)) fail(`${at}.countries.${cc}: unknown kind ${k}`);
        if (!isCount(n) || n === 0) fail(`${at}.countries.${cc}.kinds.${k} must be a non-zero count`);
      }
      if (sum(c.kinds) !== c.total) fail(`${at}.countries.${cc}: kinds don't add up to total`);
    }
  }
  if (!Array.isArray(d.daily) || d.daily.length !== 90) return fail(`${file}: daily must list 90 days`);
  d.daily.forEach((day, i) => {
    const at = `${file} daily[${i}]`;
    if (!sameKeys(day, ["day", "total", "kinds", "tripwires"])) return fail(`${at}: keys must be day, total, kinds, tripwires`);
    if (!isCount(day.tripwires)) fail(`${at}.tripwires is not a count`);
    if (!/^\d{4}-\d\d-\d\d$/.test(day.day)) fail(`${at}.day is not YYYY-MM-DD`);
    else if (i && Date.parse(day.day) - Date.parse(d.daily[i - 1].day) !== 864e5) fail(`${at}: days must be consecutive, oldest first`);
    if (!isCount(day.total)) fail(`${at}.total is not a count`);
    checkKinds(day.kinds, at);
    if (isObj(day.kinds) && sum(day.kinds) !== day.total) fail(`${at}: kinds don't add up to total`);
  });
}
checkStats("data/stats.json");
checkStats("data/demo-stats.json");

// 4. The map geometry.
try {
  const w = JSON.parse(readFileSync(join(SITE, "assets/world.json"), "utf8"));
  const outlines = Object.values(w.c || {}).filter((c) => typeof c.d === "string" && c.d.length).length;
  if (!(outlines > 150)) fail(`assets/world.json has ${outlines} country outlines, expected more than 150`);
} catch (e) {
  fail(`assets/world.json: ${e.message}`);
}

// 5. No absolute URLs except links to the Deadfall repo (tools/ is exempt).
const OK_URL = /^https:\/\/github\.com\/nicholaslegit-sys\/deadfall(?=[/"'?#)\s<]|$)/;
for (const f of files) {
  const r = rel(f);
  if (r.startsWith("tools/")) continue;
  const text = readFileSync(f, "latin1");
  for (const m of text.matchAll(/https?:\/\/[^\s"'<>)]*/gi))
    if (!OK_URL.test(text.slice(m.index, m.index + m[0].length + 1))) fail(`${r}: absolute URL not allowed: ${m[0].slice(0, 80)}`);
}

// 6. A content security policy that allows only the page's own files, and nothing it would block.
{
  const html = readFileSync(join(SITE, "index.html"), "utf8");
  const csp = html.match(/<meta http-equiv="Content-Security-Policy" content="([^"]+)">/)?.[1] ?? "";
  for (const want of ["default-src 'none'", "script-src 'self'", "style-src 'self'", "base-uri 'none'", "form-action 'none'"])
    if (!csp.includes(want)) fail(`index.html: the content security policy lacks ${want}`);
  if (/unsafe-/.test(csp)) fail("index.html: the content security policy allows something unsafe");
  if (/<script(?![^>]*\bsrc=)|<style|\son\w+=|style="/i.test(html)) fail("index.html: inline script, style or handler, which the policy blocks");
  if (/style=/i.test(readFileSync(join(SITE, "app.js"), "utf8"))) fail("app.js: an inline style attribute, which the policy blocks");
}

if (errors.length) {
  for (const e of errors) console.error(`✗ ${e}`);
  process.exit(1);
}
console.log("SITE OK");
