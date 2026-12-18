#!/usr/bin/env node
// Builds the GitHub wiki from docs/. docs/ stays the source, because wiki pages can be edited without a pull request
// and nobody reviews them; the wiki workflow overwrites the wiki with this on every change to docs/.
//   node .github/scripts/wiki.mjs <out-dir>     write Home, _Sidebar, _Footer and one page per doc
//   node .github/scripts/wiki.mjs --selftest    build into a temporary folder and check every link
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const REPO = "https://github.com/nicholaslegit-sys/deadfall";
// Each doc, its wiki page, and its name in the sidebar, in reading order.
const PAGES = [
  ["install.md", "Install", "Install"],
  ["real-time-protection.md", "Real-time-protection", "Real-time protection"],
  ["scanning.md", "Scanning-and-analysis", "Scanning and analysis"],
  ["cage.md", "The-Cage", "The Cage"],
  ["weak-spots.md", "Weak-spots", "Your Mac's weak spots"],
  ["fire-drill.md", "Fire-drill", "Fire drill"],
  ["security-model.md", "How-it-defends-itself", "How it defends itself"],
  ["native.md", "Experimental-macOS-builds", "Experimental macOS builds"],
  ["privacy.md", "Privacy", "Privacy"],
];
const wikiPage = Object.fromEntries(PAGES.map(([file, page]) => [file, page]));

// Relative links resolve against where the file sits in the repo: a doc becomes its wiki page, anything else a link
// back into the repo on GitHub. Absolute links and same-page anchors are left alone.
function relink(md, base) {
  return md.replace(/\]\((?![a-z]+:|#)([^)\s#]+)(#[^)\s]*)?\)/g, (_, path, hash = "") => {
    const url = new URL(path, base).href;
    const doc = url.match(/\/blob\/main\/docs\/([^/]+\.md)$/);
    return `](${doc && wikiPage[doc[1]] ? wikiPage[doc[1]] : url}${hash})`;
  });
}

export function build(out) {
  mkdirSync(out, { recursive: true });
  for (const [file, page, title] of PAGES) {
    const md = readFileSync(join("docs", file), "utf8")
      .replace(/^<sub>.*<\/sub>\n+(---\n+)?/, "")            // the nav bar: the sidebar does its job here
      .replace(new RegExp(`^# ${title.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\n+`), "");   // the wiki shows the title
    writeFileSync(join(out, page + ".md"), relink(md, `${REPO}/blob/main/docs/`));
  }
  const readme = readFileSync("README.md", "utf8");
  const inside = readme.match(/\n## What's inside\n[\s\S]*?(?=\n## )/)?.[0];
  if (!inside) throw new Error("README.md has no \"What's inside\" section to build Home from");
  writeFileSync(join(out, "Home.md"), relink(
    `Deadfall is a free tripwire antivirus for macOS: decoys that catch stealers the moment they bite, a full virus scanner that works without them, and nothing to pay for. New here? Start with **[Install](docs/install.md)**.\n` +
    inside.replace("\n## What's inside\n", "\n## Pages\n") +
    `\nThe project, the source and the releases are on the [main page](${REPO}). Security bugs go through [SECURITY.md](${REPO}/blob/main/SECURITY.md), never the wiki or an issue.\n`,
    `${REPO}/blob/main/`));
  writeFileSync(join(out, "_Sidebar.md"), `**[Deadfall](Home)**\n\n${PAGES.map(([, page, title]) => `- [${title}](${page})`).join("\n")}\n\n[Source and downloads](${REPO})\n`);
  writeFileSync(join(out, "_Footer.md"), `This wiki is built from [docs/](${REPO}/tree/main/docs) on every change. To fix something, open a pull request there; edits made here are overwritten.\n`);
}

function selftest() {
  const out = mkdtempSync(join(tmpdir(), "deadfall-wiki-"));
  const problems = [];
  try {
    build(out);
    const files = readdirSync(out);
    const pages = new Set(files.map((f) => f.replace(/\.md$/, "")));
    for (const [file] of PAGES) if (!existsSync(join("docs", file))) problems.push(`docs/${file} is listed but missing`);
    for (const f of readdirSync("docs")) if (f.endsWith(".md") && !wikiPage[f]) problems.push(`docs/${f} has no wiki page`);
    for (const f of files) {
      const md = readFileSync(join(out, f), "utf8");
      if (/<sub>|\]\(\.\.?\//.test(md)) problems.push(`${f} still has the nav bar or a relative path`);
      for (const [, target] of md.matchAll(/\]\(([^)\s]+)\)/g)) {
        if (/^(https?:|mailto:|#)/.test(target)) continue;
        if (!pages.has(target.split("#")[0])) problems.push(`${f} links to a page that doesn't exist: ${target}`);
      }
    }
    for (const [, page, title] of PAGES) {
      const md = readFileSync(join(out, page + ".md"), "utf8");
      if (md.startsWith(`# ${title}`)) problems.push(`${page} repeats its title`);
      if (md.trim().length < 200) problems.push(`${page} is nearly empty`);
    }
    const home = readFileSync(join(out, "Home.md"), "utf8");
    if (!PAGES.every(([, page]) => home.includes(`](${page})`))) problems.push("Home doesn't link every page");
    if (!/\]\(Weak-spots#?[^)]*\)/.test(readFileSync(join(out, "_Sidebar.md"), "utf8"))) problems.push("the sidebar is missing pages");
    // Negative control: a link to a page that doesn't exist must be caught by the same check.
    writeFileSync(join(out, "Bad.md"), "[x](No-such-page)");
    const caught = [...readFileSync(join(out, "Bad.md"), "utf8").matchAll(/\]\(([^)\s]+)\)/g)].some(([, t]) => !pages.has(t));
    if (!caught) problems.push("the link check can't see a broken link");
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
  for (const p of problems) console.log("FAIL " + p);
  if (problems.length) process.exit(1);
  console.log("WIKI OK");
}

const arg = process.argv[2];
if (arg === "--selftest") selftest();
else if (arg) build(arg);
else { console.error("usage: wiki.mjs <out-dir> | --selftest"); process.exit(2); }
