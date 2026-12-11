#!/usr/bin/env node
// CHANGELOG.md is the one list of changes: GitHub's release notes are a version's section of it, and the app shows it.
//   node .github/scripts/changelog.mjs check            the format, and every line under its kind's badge with its icon
//   node .github/scripts/changelog.mjs notes 1.2.3      that version's section, as release notes (or Unreleased)
//   node .github/scripts/changelog.mjs cut 1.2.3        turn Unreleased into 1.2.3 and set Info.plist to it
//   node .github/scripts/changelog.mjs --selftest
import { readFileSync, writeFileSync } from "node:fs";

export const KINDS = {
  Added: { icon: "✚", color: "2F7D4F" },
  Improved: { icon: "▲", color: "4F6D7A" },
  Fixed: { icon: "✔", color: "2E5E99" },
  Removed: { icon: "✖", color: "B23A2E" },
  Security: { icon: "⚑", color: "B7791F" },
};
export const badge = (k) => `![${k}](https://img.shields.io/badge/${k.toUpperCase()}-${KINDS[k].color}?style=flat-square)`;
const HEAD = /^## (Unreleased|(\d+\.\d+\.\d+) · (\d{4}-\d{2}-\d{2}))$/;
const newer = (a, b) => { const x = a.split(".").map(Number), y = b.split(".").map(Number); return x[0] - y[0] || x[1] - y[1] || x[2] - y[2]; };

/** Every problem in the file, each with its line number. None means it's fine. */
export function check(md) {
  const errors = [], seen = [];
  let section = null, kind = null, kinds = new Set(), lines = 0;
  const close = (n) => { if (section && kind && !lines) errors.push(`line ${n}: ${kind} under ${section} has no changes`); };
  md.replace(/<!--[\s\S]*?-->/g, (c) => c.replace(/[^\n]/g, "")).split("\n").forEach((line, i) => {
    const n = i + 1;
    if (line.startsWith("## ")) {
      close(n);
      const m = line.match(HEAD);
      if (!m) return errors.push(`line ${n}: a section is "## Unreleased" or "## 1.2.3 · 2026-12-31", not "${line}"`);
      section = m[2] ?? "Unreleased"; kind = null; kinds = new Set(); lines = 0;
      if (seen.includes(section)) errors.push(`line ${n}: ${section} appears twice`);
      if (m[2] && seen.length && seen.at(-1) !== "Unreleased" && newer(seen.at(-1), m[2]) <= 0) errors.push(`line ${n}: ${m[2]} is below ${seen.at(-1)}; newest goes first`);
      if (section === "Unreleased" && seen.length) errors.push(`line ${n}: Unreleased goes first`);
      seen.push(section);
    } else if (line.startsWith("![")) {
      const k = line.match(/^!\[(\w+)\]/)?.[1];
      if (!section) return errors.push(`line ${n}: a badge before any section`);
      if (!KINDS[k] || line !== badge(k)) return errors.push(`line ${n}: badges are exactly one of: ${Object.keys(KINDS).map(badge).join("  ")}`);
      close(n);
      if (kinds.has(k)) errors.push(`line ${n}: ${k} appears twice under ${section}`);
      kind = k; kinds.add(k); lines = 0;
    } else if (/^\s*[-*] /.test(line)) {
      if (!kind) return errors.push(`line ${n}: a change before any badge; put it below Added, Improved, Fixed, Removed or Security`);
      if (!line.startsWith(`- ${KINDS[kind].icon} `) || line.trim().length < 6) errors.push(`line ${n}: changes under ${kind} start with "- ${KINDS[kind].icon} "`);
      lines++;
    }
  });
  close(md.split("\n").length);
  return errors;
}

/** One version's section, without its heading: the release notes. */
export function notes(md, version) {
  const parts = md.split(/^## /m), part = parts.find((p) => p.startsWith(version === "Unreleased" ? "Unreleased\n" : `${version} · `));
  if (!part) throw new Error(`CHANGELOG.md has no "## ${version} · <date>" section.`);
  return part.slice(part.indexOf("\n") + 1).trim() + "\n";
}

/** Unreleased becomes `version`, dated today; Info.plist gets the version and a build number one higher. */
export function cut(md, plist, version, date = new Date().toISOString().slice(0, 10)) {
  if (!/^\d+\.\d+\.\d+$/.test(version)) throw new Error(`${version} isn't a version like 1.2.3.`);
  if (!/^## Unreleased$/m.test(md)) throw new Error("CHANGELOG.md has no Unreleased section to release.");
  const old = plist.match(/<key>CFBundleShortVersionString<\/key>\s*<string>([^<]+)<\/string>/)[1];
  if (newer(version, old) <= 0) throw new Error(`${version} isn't newer than ${old}.`);
  const out = md.replace(/^## Unreleased$/m, `## ${version} · ${date}`);
  const errors = check(out);
  if (errors.length) throw new Error(errors.join("\n"));
  return [out, plist
    .replace(/(<key>CFBundleShortVersionString<\/key>\s*<string>)[^<]+/, `$1${version}`)
    .replace(/(<key>CFBundleVersion<\/key>\s*<string>)(\d+)/, (_, a, b) => a + (Number(b) + 1))];
}

function selftest() {
  const ok = (cond, what) => { if (!cond) { console.error(`FAIL: ${what}`); process.exit(1); } };
  const good = `# Changelog\n\n<!-- ## not a section -->\n\n## Unreleased\n\n${badge("Fixed")}\n\n- ✔ A fix.\n\n## 1.10.0 · 2026-12-12\n\n${badge("Added")}\n\n- ✚ **New** thing.\n- ✚ Another.\n\n${badge("Security")}\n\n- ⚑ Safer.\n\n## 1.9.0 · 2026-12-01\n\n${badge("Removed")}\n\n- ✖ Gone.\n`;
  ok(check(good).length === 0, `a good changelog passes (${check(good)})`);
  const bad = (from, to, says) => { const e = check(good.replace(from, to)); ok(e.some((x) => x.includes(says)), `"${to.slice(0, 30)}" is caught (${e})`); };
  bad("- ✔ A fix.", "- ✚ A fix.", 'start with "- ✔ "');
  bad("- ✔ A fix.", "* A fix.", 'start with "- ✔ "');
  bad("FIXED-2E5E99", "FIXED-000000", "badges are exactly");
  bad("## 1.9.0 · 2026-12-01", "## 1.11.0 · 2026-12-01", "newest goes first");
  bad("## 1.9.0 · 2026-12-01", "## v1.9.0", "a section is");
  bad(`${badge("Removed")}\n\n- ✖ Gone.`, `${badge("Removed")}\n`, "has no changes");
  bad(`## Unreleased\n\n${badge("Fixed")}\n\n- ✔ A fix.`, `## Unreleased\n\n- ✔ A fix.`, "before any badge");
  bad("## 1.9.0 · 2026-12-01", "## 1.10.0 · 2026-12-01", "appears twice");
  ok(notes(good, "1.10.0") === `${badge("Added")}\n\n- ✚ **New** thing.\n- ✚ Another.\n\n${badge("Security")}\n\n- ⚑ Safer.\n`, "notes are the section without its heading");
  ok(notes(good, "Unreleased") === `${badge("Fixed")}\n\n- ✔ A fix.\n`, "Unreleased has notes too, for a rehearsal");
  let threw = false; try { notes(good, "1.1.0"); } catch { threw = true; }
  ok(threw, "notes for a version that isn't there refuse");
  const plist = "<key>CFBundleShortVersionString</key>\n\t<string>1.10.0</string>\n\t<key>CFBundleVersion</key>\n\t<string>7</string>";
  const [md2, plist2] = cut(good, plist, "1.11.0", "2026-12-20");
  ok(md2.includes("## 1.11.0 · 2026-12-20\n") && !md2.includes("Unreleased") && plist2.includes("<string>1.11.0</string>") && plist2.includes("<string>8</string>"), "cut releases Unreleased and bumps Info.plist");
  for (const v of ["1.10.0", "1.2.0", "x"]) { threw = false; try { cut(good, plist, v); } catch { threw = true; } ok(threw, `cut refuses ${v}`); }
  console.log("CHANGELOG SELFTEST OK");
}

const [cmd, arg] = process.argv.slice(2);
if (cmd === "--selftest") selftest();
else if (cmd === "check") {
  const errors = check(readFileSync("CHANGELOG.md", "utf8"));
  for (const e of errors) console.log(`::error file=CHANGELOG.md::${e}`);
  if (errors.length) process.exit(1);
  console.log("CHANGELOG OK");
} else if (cmd === "notes" && arg) process.stdout.write(notes(readFileSync("CHANGELOG.md", "utf8"), arg));
else if (cmd === "cut" && arg) {
  const [md, plist] = cut(readFileSync("CHANGELOG.md", "utf8"), readFileSync("Resources/Info.plist", "utf8"), arg);
  writeFileSync("CHANGELOG.md", md);
  writeFileSync("Resources/Info.plist", plist);
  console.log(`CHANGELOG.md and Info.plist now say ${arg}. Commit and push to main, and the Release workflow builds, tests and publishes it.`);
} else {
  console.error("usage: changelog.mjs check | notes <version> | cut <version> | --selftest");
  process.exit(2);
}
