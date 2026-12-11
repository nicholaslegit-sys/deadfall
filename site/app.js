// Deadfall threat map. Plain script, no dependencies, nothing loaded from elsewhere.
"use strict";
(() => {
  const $ = (s) => document.querySelector(s);
  const KINDS = ["stealer", "ransomware", "dropper", "miner", "clipper", "spyware", "persistence", "malware", "tamper"];
  // Plain-word meanings, from docs/privacy.md.
  const KIND = {
    stealer: ["Stealer", "Something going for passwords, cookies, wallets or the keychain: a decoy taken, a guarded file or browser store read, a fake password prompt."],
    ransomware: ["Ransomware", "Files being encrypted en masse, or backups being deleted."],
    dropper: ["Dropper", "A downloaded program or script run without the owner's say: first-run catches, curl | sh, disk image tricks, loader chains."],
    miner: ["Miner", "A crypto miner."],
    clipper: ["Clipper", "A copied crypto address swapped, or a poisoned paste-into-Terminal command."],
    spyware: ["Spyware", "An unsigned or untrusted program starting to listen to the keyboard or the microphone."],
    persistence: ["Persistence", "Something setting itself up to start on its own, that the owner then removed through Deadfall."],
    malware: ["Malware", "A scan matching known malware."],
    tamper: ["Tamper", "Something trying to stop, pause or change Deadfall itself."],
  };
  const TRIPS = ["browser", "wallet", "devkey", "messaging", "custom", "guarded"];
  // [name, as it reads before "tripwire", meaning]
  const TRIP = {
    browser: ["Browser", "browser", "Decoy browser passwords, cookies or keys taken."],
    wallet: ["Wallet", "wallet", "A decoy crypto wallet taken."],
    devkey: ["Developer keys", "developer key", "Decoy developer keys taken: AWS, SSH, Kubernetes, GitHub CLI, Google Cloud."],
    messaging: ["Messaging", "messaging", "A decoy Telegram session taken."],
    custom: ["Custom decoy", "custom decoy", "A decoy the owner laid themselves."],
    guarded: ["Guarded file", "guarded file", "One of the owner's real secret files, guarded by the tripwire."],
  };
  const WIN = {
    today: { days: 1, phrase: "today", foot: "Today, by country" },
    "7d": { days: 7, phrase: "in the last 7 days", foot: "The last 7 days, by country" },
    "30d": { days: 30, phrase: "in the last 30 days", foot: "The last 30 days, by country" },
    all: { days: 90, phrase: "since counting began", foot: "All time, by country" },
  };
  const PAD = 14; // map viewBox margin, room for the plate's cut edge
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  const isDemo = new URLSearchParams(location.search).has("demo");
  const fmt = (n) => n.toLocaleString("en-US");
  const plural = (n, one, many) => (n === 1 ? one : many);
  let regions = null;
  try { regions = new Intl.DisplayNames(["en"], { type: "region" }); } catch { /* old browser: codes */ }
  const nameOf = (cc) => {
    if (cc === "XX") return "Unknown country";
    if (cc === "T1") return "Tor exit";
    try { return regions?.of(cc) ?? cc; } catch { return cc; }
  };
  const el = (tag, cls, text) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  };

  // kind: one of KINDS or null. trip: null, "*" (every tripwire) or one of TRIPS. Never both.
  const state = { data: null, world: null, win: "7d", kind: null, trip: null, pinned: null, showAll: false, dayCursor: null };
  const stamps = new Map(); // cc -> { g, ink, ghost, core, halo, x, y, r, c }
  let navOrder = []; // focusable stamps, west to east

  // --- Measures ---------------------------------------------------------------
  // Windows carry tripwires as {total, types}; countries as {type: n}, left out when none.
  const tripTypes = (e) => { const t = e?.tripwires; return t && typeof t === "object" ? (t.types && typeof t.types === "object" ? t.types : t) : {}; };
  const tripsOf = (e, t = "*") => { const ty = tripTypes(e); return t === "*" ? TRIPS.reduce((a, k) => a + (ty[k] || 0), 0) : ty[t] || 0; };
  const valueOf = (e) => (!e ? 0 : state.trip ? tripsOf(e, state.trip) : state.kind ? e.kinds?.[state.kind] || 0 : e.total || 0);
  // Tripwires are part of the stealer count, so they show inside "all" and "stealer" only.
  const showsCore = () => !state.trip && (!state.kind || state.kind === "stealer");
  const coreOf = (e) => (showsCore() ? tripsOf(e) : 0);
  const dayVal = (d) => (state.trip ? d.tripwires || 0 : state.kind ? d.kinds?.[state.kind] || 0 : d.total || 0);
  const dayCore = (d) => (showsCore() ? d.tripwires || 0 : 0);
  function what(n) {
    if (state.trip) return `${state.trip === "*" ? "" : TRIP[state.trip][1] + " "}${plural(n, "tripwire", "tripwires")} sprung`;
    if (state.kind) return `${state.kind} ${plural(n, "catch", "catches")}`;
    return plural(n, "threat caught", "threats caught");
  }
  const win = () => state.data.windows[state.win];
  const windowTotal = () => valueOf(win());
  function rows() {
    return Object.entries(win().countries)
      .filter(([cc]) => /^[A-Z][A-Z0-9]$/.test(cc))
      .map(([cc, e]) => ({ cc, e, v: valueOf(e) }))
      .filter((r) => r.v > 0)
      .sort((a, b) => b.v - a.v || a.cc.localeCompare(b.cc));
  }
  const topKinds = (e, n) => KINDS.filter((k) => e?.kinds?.[k] > 0).sort((a, b) => e.kinds[b] - e.kinds[a]).slice(0, n);
  const topTrips = (e, n) => { const ty = tripTypes(e); return TRIPS.filter((t) => ty[t] > 0).sort((a, b) => ty[b] - ty[a]).slice(0, n); };

  // --- Data -------------------------------------------------------------------
  function emptyData() {
    const w = () => ({ total: 0, kinds: {}, countries: {} });
    return { v: 1, generated: null, windows: { today: w(), "7d": w(), "30d": w(), all: w() }, daily: [] };
  }
  function usable(d) {
    return d && d.v === 1 && d.windows && Array.isArray(d.daily) &&
      Object.keys(WIN).every((w) => d.windows[w] && Number.isFinite(d.windows[w].total) && d.windows[w].kinds && d.windows[w].countries);
  }

  // --- Paper grain, made once on a canvas --------------------------------------
  function grain() {
    try {
      const c = document.createElement("canvas");
      c.width = c.height = 180;
      const g = c.getContext("2d");
      const img = g.createImageData(180, 180);
      for (let i = 0; i < img.data.length; i += 4) {
        const r = Math.random();
        img.data[i] = 27; img.data[i + 1] = 27; img.data[i + 2] = 31;
        img.data[i + 3] = r < 0.5 ? r * 22 : r > 0.995 ? 60 : 0;
      }
      g.putImageData(img, 0, 0);
      document.body.style.setProperty("--grain", `url(${c.toDataURL()})`);
    } catch { /* plain paper is fine */ }
  }

  // --- Map: built once ---------------------------------------------------------
  function seeded(seed) {
    let s = seed % 2147483647 || 1;
    return () => (s = (s * 16807) % 2147483647) / 2147483647;
  }
  function gouges(w, h) { // the carved-away streaks of the app icon's sky, cut into the sea
    const r = seeded(7);
    let d = "";
    for (let i = 0; i < 56; i++) {
      const x = r() * w, y = r() * h, len = 14 + r() ** 2 * 80, t = 0.7 + r() * 1.5, dy = (r() - 0.5) * 2;
      d += `M${x.toFixed(1)} ${y.toFixed(1)}q${(len / 2).toFixed(1)} ${(-t).toFixed(1)} ${len.toFixed(1)} ${dy.toFixed(1)}` +
        `q${(-len / 2).toFixed(1)} ${(t * 0.8).toFixed(1)} ${(-len).toFixed(1)} ${(-dy).toFixed(1)}z`;
    }
    return d;
  }
  function buildMap() {
    const { w, h, c } = state.world;
    const svg = $("#map");
    svg.setAttribute("viewBox", `${-PAD} ${-PAD} ${w + 2 * PAD} ${h + 2 * PAD}`);
    let land = "";
    for (const [cc, g] of Object.entries(c)) if (g.d && /^[A-Z]{2}$/.test(cc)) land += `<path class="land" data-cc="${cc}" d="${g.d}"/>`;
    svg.innerHTML =
      `<rect class="sea" x="${-PAD + 5}" y="${-PAD + 5}" width="${w + 2 * PAD - 10}" height="${h + 2 * PAD - 10}" filter="url(#cut)"/>` +
      `<path class="gouges" d="${gouges(w, h)}"/>` +
      `<g class="lands" filter="url(#cut-fine)">${land}</g>` +
      `<g class="stamps" filter="url(#cut-fine)"></g>`;

    svg.addEventListener("pointermove", (e) => {
      if (e.pointerType === "touch") return;
      const t = e.target.closest("[data-cc]");
      setHover(t ? t.dataset.cc : null, e);
    });
    svg.addEventListener("pointerleave", () => setHover(null));
    svg.addEventListener("pointerenter", (e) => { if (e.pointerType !== "touch") stopReplay(true); });
    svg.addEventListener("click", (e) => {
      stopReplay(true);
      const t = e.target.closest("[data-cc]");
      pin(t && t.dataset.cc !== state.pinned ? t.dataset.cc : null);
    });
    svg.addEventListener("focusin", (e) => {
      stopReplay(true);
      const t = e.target.closest(".stamp");
      if (t) setHover(t.dataset.cc, null);
    });
    svg.addEventListener("focusout", () => setHover(null));
    svg.addEventListener("keydown", onMapKey);
  }

  // Screen pixels per viewBox unit, so marks stay legible on a phone.
  const mapScale = () => ($("#map").clientWidth || 1000) / (state.world.w + 2 * PAD);
  function radiusFn(vmax) {
    const k = mapScale();
    const rmax = Math.max(24, 11 / k), rmin = Math.max(2, 2.8 / k);
    return (v) => (v > 0 && vmax > 0 ? Math.max(rmin, rmax * Math.sqrt(v / vmax)) : 0); // area follows the count
  }

  function renderStamps() {
    const g = $("#map .stamps");
    if (!g) return;
    const c = state.world.c;
    const list = rows().filter((r) => c[r.cc]?.p);
    const radius = radiusFn(list[0]?.v || 0);
    const k = mapScale(), off = 1.6 / k;
    const focused = document.activeElement?.closest?.(".stamp")?.dataset.cc;
    stamps.clear();
    g.innerHTML = list.map(({ cc }) => {
      const [x, y] = c[cc].p;
      return `<g class="stamp${state.trip ? " is-trip" : ""}" data-cc="${cc}" role="button" tabindex="-1">` +
        `<circle class="ghost" cx="${x + off}" cy="${y + off}"/><circle class="ink" cx="${x}" cy="${y}"/>` +
        `<circle class="core" cx="${x}" cy="${y}"/><circle class="halo" cx="${x}" cy="${y}"/></g>`;
    }).join("");
    for (const { cc, e, v } of list) {
      const node = g.querySelector(`[data-cc="${cc}"]`);
      const [ghost, ink, core, halo] = node.children;
      const s = { g: node, ink, ghost, core, halo, x: c[cc].p[0], y: c[cc].p[1], r: radius(v), c: 0, gap: 3.5 / k };
      s.c = Math.min(s.r, radius(coreOf(e)));
      setR(s);
      const t = coreOf(e);
      node.setAttribute("aria-label", `${nameOf(cc)}, ${fmt(v)} ${what(v)} ${WIN[state.win].phrase}` +
        (t ? `, ${fmt(t)} by ${plural(t, "tripwire", "tripwires")}` : ""));
      if (cc === state.pinned) node.classList.add("pinned");
      stamps.set(cc, s);
    }
    navOrder = [...stamps.values()].sort((a, b) => a.x - b.x).map((s) => s.g);
    const start = (focused && stamps.get(focused)?.g) || (state.pinned && stamps.get(state.pinned)?.g) || navOrder[0];
    if (start) start.tabIndex = 0;
    if (focused && stamps.get(focused)) stamps.get(focused).g.focus({ preventScroll: true });
    $("#map").setAttribute("aria-label", list.length ? `Map: ${list.length} countries with ${what(2)} ${WIN[state.win].phrase}` : `Map: no ${what(2)} for this window`);
    renderKey(list[0]?.v || 0, radius);
  }
  function setR(s) {
    const r = s.r.toFixed(2);
    s.ink.setAttribute("r", r);
    s.ghost.setAttribute("r", r);
    s.core.setAttribute("r", Math.max(0, Math.min(s.c, s.r - s.gap / 2)).toFixed(2)); // always leave an ink ring
    s.halo.setAttribute("r", (s.r + s.gap).toFixed(2));
  }

  function renderKey(vmax, radius) {
    const key = $("#key");
    key.textContent = "";
    if (!vmax) return;
    const k = mapScale();
    const nice = (v) => { const p = 10 ** Math.floor(Math.log10(v)); return [5, 2, 1].map((m) => m * p).find((x) => x <= v); };
    const vals = [...new Set([nice(vmax), vmax >= 10 ? nice(vmax / 10) : null].filter(Boolean))].sort((a, b) => a - b);
    for (const v of vals) {
      const r = radius(v) * k;
      const item = el("span", "key-item");
      item.innerHTML = `<svg width="${2 * r + 2}" height="${2 * r + 2}"><circle class="k-ink" cx="${r + 1}" cy="${r + 1}" r="${r}" ${state.trip ? 'style="fill:var(--rust)"' : ""}/></svg>`;
      item.append(el("span", null, fmt(v)));
      key.append(item);
    }
    if (showsCore()) {
      const item = el("span", "key-item");
      item.innerHTML = `<svg width="18" height="18"><circle class="k-ink" cx="9" cy="9" r="8"/><circle class="k-core" cx="9" cy="9" r="4.5"/></svg>`;
      item.append(el("span", null, "rust centre: tripwires"));
      key.append(item);
    }
  }

  // --- Hover, focus, pin -------------------------------------------------------
  function tripLine(e) {
    const ty = tripTypes(e);
    const top = topTrips(e, 3);
    if (!top.length) return null;
    const n = tripsOf(e);
    return `${fmt(n)} by ${plural(n, "tripwire", "tripwires")}: ${top.map((t) => `${TRIP[t][0]} ${fmt(ty[t])}`).join(", ")}`;
  }
  function setHover(cc, e) {
    document.querySelectorAll("#map .hot").forEach((n) => n.classList.remove("hot"));
    const tip = $("#tip");
    if (!cc) { tip.hidden = true; return; }
    document.querySelectorAll(`#map [data-cc="${cc}"]`).forEach((n) => n.classList.add("hot"));
    const entry = win().countries[cc];
    const v = valueOf(entry);
    tip.textContent = "";
    tip.append(el("span", "tip-name", nameOf(cc)));
    if (v > 0) {
      tip.append(el("b", null, fmt(v)), el("span", null, `${what(v)} ${WIN[state.win].phrase}`));
      if (!state.kind && !state.trip) tip.append(el("span", "tip-line", topKinds(entry, 3).map((k) => `${KIND[k][0]} ${fmt(entry.kinds[k])}`).join(", ")));
      if (state.trip === "*") tip.append(el("span", "tip-line", topTrips(entry, 3).map((t) => `${TRIP[t][0]} ${fmt(tripTypes(entry)[t])}`).join(", ")));
      const line = showsCore() && tripLine(entry);
      if (line) tip.append(el("span", "tip-line tip-trip", line));
    } else {
      tip.append(el("span", null, `No ${what(2)} ${WIN[state.win].phrase}`));
    }
    tip.hidden = false;
    const plate = $("#plate").getBoundingClientRect();
    let x, y;
    if (e) { x = e.clientX - plate.left; y = e.clientY - plate.top; }
    else {
      const s = stamps.get(cc);
      const b = (s ? s.ink : document.querySelector(`#map .land[data-cc="${cc}"]`)).getBoundingClientRect();
      x = b.left + b.width / 2 - plate.left; y = b.top + b.height / 2 - plate.top;
    }
    const tw = tip.offsetWidth, th = tip.offsetHeight;
    let left = x + 16, top = y - th - 12;
    if (left + tw > plate.width) left = x - tw - 16;
    if (top < 0) top = y + 18;
    tip.style.left = `${Math.max(0, left)}px`;
    tip.style.top = `${Math.min(top, plate.height - th)}px`;
  }

  function pin(cc) {
    state.pinned = cc;
    document.querySelectorAll("#map .pinned").forEach((n) => n.classList.remove("pinned"));
    if (cc) document.querySelectorAll(`#map [data-cc="${cc}"]`).forEach((n) => n.classList.add("pinned"));
    renderPin();
  }
  function pinList(title, items, max, isTrip, dimExcept) {
    const wrap = el("div");
    wrap.append(el("h4", null, title));
    const ul = el("ul");
    for (const [key, label, n] of items) {
      const li = el("li", dimExcept && key !== dimExcept ? "dim" : null);
      li.append(el("span", null, label), el("span", null, fmt(n)), bar(n / max, isTrip));
      ul.append(li);
    }
    wrap.append(ul);
    return wrap;
  }
  function renderPin() {
    const box = $("#pin");
    const cc = state.pinned;
    box.textContent = "";
    if (!cc) { box.hidden = true; return; }
    const entry = win().countries[cc];
    const v = valueOf(entry);
    const head = el("div", "pin-head");
    head.append(el("h3", null, nameOf(cc)), el("p", "pin-n", fmt(v)), el("p", "pin-l", `${what(v)} ${WIN[state.win].phrase}`));
    const close = el("button", "pin-close", "×");
    close.type = "button";
    close.setAttribute("aria-label", "Close");
    close.addEventListener("click", () => { const s = stamps.get(cc); pin(null); s?.g.focus(); });
    box.append(head, close);
    const lists = el("div", "pin-lists");
    const ks = topKinds(entry, 9), ts = topTrips(entry, 6), ty = tripTypes(entry);
    if (ks.length && !state.trip) lists.append(pinList("By kind", ks.map((k) => [k, KIND[k][0], entry.kinds[k]]), entry.kinds[ks[0]], false, state.kind));
    if (ts.length && (showsCore() || state.trip)) {
      const n = tripsOf(entry);
      lists.append(pinList(state.trip ? "By tripwire" : `Tripwires sprung: ${fmt(n)}`, ts.map((t) => [t, TRIP[t][0], ty[t]]), ty[ts[0]], true, state.trip !== "*" ? state.trip : null));
    }
    if (!lists.childElementCount) lists.append(el("p", "none", "Nothing reported for this window."));
    box.append(lists);
    box.hidden = false;
  }
  function bar(f, isTrip) {
    const b = el("span", `bar${isTrip ? " trip" : ""}${f > 0 ? "" : " zero"}`);
    const i = el("i");
    i.style.width = `${(f * 100).toFixed(1)}%`;
    b.append(i);
    return b;
  }

  function onMapKey(e) {
    const cur = e.target.closest(".stamp");
    if (e.key === "Escape") { pin(null); setHover(null); return; }
    if (!cur) return;
    const i = navOrder.indexOf(cur);
    let next = null;
    if (e.key === "ArrowRight" || e.key === "ArrowDown") next = navOrder[(i + 1) % navOrder.length];
    else if (e.key === "ArrowLeft" || e.key === "ArrowUp") next = navOrder[(i - 1 + navOrder.length) % navOrder.length];
    else if (e.key === "Home") next = navOrder[0];
    else if (e.key === "End") next = navOrder[navOrder.length - 1];
    else if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      pin(state.pinned === cur.dataset.cc ? null : cur.dataset.cc);
      return;
    }
    if (next) {
      e.preventDefault();
      cur.tabIndex = -1;
      next.tabIndex = 0;
      next.focus();
    }
  }

  // --- Replay: today's per-country totals, pressed one kind at a time ----------
  // It replays daily totals in a made-up order. Nothing here has a time of day.
  const R = { raf: 0, playing: false };
  const canReplay = () => !reduced.matches && state.world && state.win === "today" && windowTotal() > 0;
  function startReplay() {
    stopReplay(false);
    if (!canReplay()) return renderReplayUI();
    const events = [];
    for (const [cc, e] of Object.entries(win().countries)) {
      if (state.trip) {
        const ty = tripTypes(e);
        for (const t of state.trip === "*" ? TRIPS : [state.trip]) if (ty[t] > 0) events.push({ cc, e, t, n: ty[t] });
      } else {
        for (const k of KINDS) if ((!state.kind || k === state.kind) && e.kinds?.[k] > 0) events.push({ cc, e, k, n: e.kinds[k] });
      }
    }
    const r = seeded([...String(state.data.generated)].reduce((a, ch) => a * 31 + ch.charCodeAt(0), 7) >>> 0);
    for (let i = events.length - 1; i > 0; i--) { const j = Math.floor(r() * (i + 1)); [events[i], events[j]] = [events[j], events[i]]; }
    renderStamps();
    Object.assign(R, { events, radius: radiusFn(rows()[0]?.v || 0), playing: true, loop: 0 });
    resetLoop(performance.now());
    for (const s of stamps.values()) { s.r = 0; s.c = 0; setR(s); }
    renderReplayUI();
    R.raf = requestAnimationFrame(tick);
  }
  function resetLoop(now) {
    Object.assign(R, { t0: now, i: 0, count: 0, cur: {}, core: {}, tickAt: 0 });
  }
  function tick(now) {
    const n = R.events.length;
    const D = Math.min(8000, Math.max(3500, n * 40)), HOLD = 2800;
    const t = now - R.t0;
    const due = Math.min(n, Math.ceil((t / D) * n));
    let last = null;
    while (R.i < due) {
      const ev = R.events[R.i++];
      R.cur[ev.cc] = (R.cur[ev.cc] || 0) + ev.n;
      if (ev.k === "stealer") R.core[ev.cc] = coreOf(ev.e); // the tripwires are inside this stealer count
      R.count += ev.n;
      const s = stamps.get(ev.cc);
      if (s) s.r = Math.max(s.r, R.radius(R.cur[ev.cc]) * 1.22); // pressed, then settles
      last = ev;
    }
    if (last && now - R.tickAt > 320) {
      R.tickAt = now;
      const desc = last.t ? `${TRIP[last.t][1]} ${plural(last.n, "tripwire", "tripwires")}`
        : `${last.k}${last.k === "stealer" && R.core[last.cc] ? `, ${fmt(R.core[last.cc])} by tripwire` : ""}`;
      $("#ticker").textContent = `${fmt(R.count)} of ${fmt(windowTotal())}, latest ${nameOf(last.cc)} +${fmt(last.n)} ${desc}`;
    }
    const lifting = t > D + HOLD;
    for (const [cc, s] of stamps) {
      const tr = lifting ? 0 : R.radius(R.cur[cc] || 0);
      const tc = lifting ? 0 : Math.min(tr, R.radius(R.core[cc] || 0));
      s.r += (tr - s.r) * 0.2;
      s.c += (tc - s.c) * 0.2;
      setR(s);
    }
    if (t > D + HOLD + 600) {
      if (++R.loop >= 3) return stopReplay(true);
      resetLoop(now);
    }
    R.raf = requestAnimationFrame(tick);
  }
  function stopReplay(settle) {
    if (!R.playing) return;
    cancelAnimationFrame(R.raf);
    R.playing = false;
    $("#ticker").textContent = "";
    if (settle) { renderStamps(); renderReplayUI(); }
  }
  function renderReplayUI() {
    const btn = $("#replay-btn"), label = $("#replay-label");
    const todayHas = state.data && valueOf(state.data.windows.today) > 0;
    btn.hidden = reduced.matches || !state.world || !todayHas;
    if (R.playing) { label.textContent = state.trip ? "Replaying today's tripwires" : "Replaying today's catches"; btn.textContent = "Stop"; }
    else {
      label.textContent = windowTotal() > 0 ? WIN[state.win].foot : "";
      btn.textContent = state.win === "today" ? "Replay" : "Replay today";
    }
    if (!btn.hidden) btn.setAttribute("aria-label", R.playing ? "Stop the replay" : state.trip ? "Replay today's tripwires" : "Replay today's catches");
    $(".plate-foot").hidden = btn.hidden && !label.textContent && !$("#key").childElementCount;
  }

  // --- Figures, lists, notes ---------------------------------------------------
  function fit(n) {
    n.style.fontSize = "";
    const room = n.parentElement.clientWidth;
    if (n.scrollWidth > room) n.style.fontSize = `${parseFloat(getComputedStyle(n).fontSize) * (room / n.scrollWidth) * 0.97}px`;
  }
  function renderHero() {
    const n = windowTotal();
    const hn = $("#hero-n");
    hn.textContent = fmt(n);
    hn.classList.toggle("is-trip", !!state.trip);
    $("#hero-l").textContent = `${what(n)} ${WIN[state.win].phrase}`;
    fit(hn);
    const fig = $("#trip-fig");
    fig.hidden = !showsCore();
    if (showsCore()) {
      const t = tripsOf(win());
      $("#trip-n").textContent = fmt(t);
      $("#trip-l").textContent = state.kind === "stealer" ? `of them by ${plural(t, "tripwire", "tripwires")}` : `${plural(t, "tripwire", "tripwires")} sprung`;
      $("#trip-sub").hidden = state.kind === "stealer";
      fit($("#trip-n"));
    }
  }

  function listItem(list, { key, label, v, f, pressed, isTrip, all, onClick }) {
    const b = el("button", all ? "kind kind-all" : "kind");
    b.type = "button";
    b.dataset.f = key;
    b.setAttribute("aria-pressed", String(pressed));
    b.append(el("span", "kind-name", label), el("span", "kind-v", fmt(v)));
    if (!all) b.append(bar(f, isTrip));
    b.setAttribute("aria-label", `${label}, ${fmt(v)} ${WIN[state.win].phrase}`);
    b.addEventListener("click", onClick);
    const li = el("li");
    li.append(b);
    list.append(li);
  }
  function clearButton(label) {
    const b = el("button", "kind-clear", label);
    b.type = "button";
    b.addEventListener("click", () => { setFilter(null, null); $("#kind-list .kind")?.focus(); });
    return b;
  }
  function renderLists() {
    const w = win();
    const kl = $("#kind-list");
    kl.textContent = "";
    const order = [...KINDS].sort((a, b) => (w.kinds[b] || 0) - (w.kinds[a] || 0));
    const kmax = w.kinds[order[0]] || 0;
    for (const k of order)
      listItem(kl, { key: `k:${k}`, label: KIND[k][0], v: w.kinds[k] || 0, f: kmax ? (w.kinds[k] || 0) / kmax : 0, pressed: state.kind === k,
        onClick: () => setFilter(state.kind === k ? null : k, null) });
    const kn = $("#kind-note");
    kn.textContent = "";
    if (state.kind) kn.append(el("b", null, `${KIND[state.kind][0]}: `), KIND[state.kind][1], clearButton("Show all threats"));
    else kn.textContent = "Pick a kind or a tripwire to show only that on the map, the chart and the table.";

    const tl = $("#trip-list");
    tl.textContent = "";
    const ty = tripTypes(w);
    const torder = [...TRIPS].sort((a, b) => (ty[b] || 0) - (ty[a] || 0));
    const tmax = ty[torder[0]] || 0;
    listItem(tl, { key: "t:*", label: "All tripwires", v: tripsOf(w), all: true, pressed: state.trip === "*",
      onClick: () => setFilter(null, state.trip === "*" ? null : "*") });
    for (const t of torder)
      listItem(tl, { key: `t:${t}`, label: TRIP[t][0], v: ty[t] || 0, f: tmax ? (ty[t] || 0) / tmax : 0, pressed: state.trip === t, isTrip: true,
        onClick: () => setFilter(null, state.trip === t ? null : t) });
    const tn = $("#trip-note");
    tn.textContent = "";
    tn.hidden = !state.trip;
    if (state.trip === "*") tn.append("Every tripwire sprung: decoys or guarded files taken.", clearButton("Show all threats"));
    else if (state.trip) tn.append(el("b", null, `${TRIP[state.trip][0]}: `), TRIP[state.trip][2], clearButton("Show all threats"));
  }

  function renderUpdated() {
    const p = $("#updated");
    const g = Date.parse(state.data.generated || "");
    p.textContent = "";
    if (isDemo) {
      p.append("Demo data: made-up numbers that show how the map works. ");
      const a = el("a", null, "See the real counts");
      a.href = "./";
      p.append(a);
    } else if (!g || g < Date.UTC(2020, 0, 1)) {
      p.textContent = "Waiting for the first counts.";
    } else {
      const d = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", hourCycle: "h23", timeZone: "UTC" }).format(g);
      p.textContent = `Updated ${d} UTC. Counts arrive through the day.`;
    }
    $("#demo-stamp").hidden = !isDemo;
  }

  function renderEmptyTag() {
    const tag = $("#map-empty");
    tag.textContent = "";
    if (windowTotal() > 0 || !state.world) { tag.hidden = true; return; }
    const ever = state.data.windows.all.total > 0;
    const head = state.kind || state.trip ? `No ${what(2)} ${WIN[state.win].phrase}.` : ever ? `Nothing caught ${WIN[state.win].phrase} yet.` : "Nothing counted yet.";
    tag.append(el("strong", null, head),
      ever ? "Macs that share their counts report once a day, so the map fills in as the day goes on."
        : "The map fills in as Macs that share their counts report what they've caught. Each sends one report a day.");
    tag.hidden = false;
  }

  // --- Per day -----------------------------------------------------------------
  const dayFmt = new Intl.DateTimeFormat("en-GB", { weekday: "short", day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
  const monthFmt = new Intl.DateTimeFormat("en-GB", { month: "short", timeZone: "UTC" });
  const niceMax = (v) => { const p = 10 ** Math.floor(Math.log10(v)); return [1, 1.5, 2, 3, 4, 5, 6, 8, 10].map((m) => m * p).find((x) => x >= v); };
  const dayGeom = { left: 0, slot: 0, n: 0 };

  function renderDays() {
    const svg = $("#days");
    const days = state.data.daily;
    const W = svg.clientWidth || 600, H = 190, top = 8, bottom = 26;
    const n = days.length;
    const inWin = Math.min(n, WIN[state.win].days);
    const typeNote = state.trip && state.trip !== "*" ? " Daily counts aren't split by tripwire type, so this shows every tripwire." : "";
    $("#days-sub").textContent = (state.win === "all" ? "Last 90 days, UTC. All time goes back further than this chart."
      : state.win === "today" ? "Last 90 days, UTC. The darker bar is today." : `Last 90 days, UTC. Darker bars are the last ${inWin} days.`) + typeNote;
    const legend = $("#days-legend");
    legend.textContent = "";
    if (showsCore()) {
      const a = el("span"), b = el("span");
      a.append(el("i"), state.kind ? "Stealer catches" : "Threats caught");
      b.append(el("i", "t"), "of them by tripwire");
      legend.append(a, b);
    }
    const vals = days.map(dayVal), cores = days.map(dayCore);
    const max = Math.max(0, ...vals);
    legend.hidden = !showsCore() || !max;
    const ink = state.trip ? ["in-t", "out-t"] : ["in", "out"];
    let out = "";
    if (!max) {
      out += `<line class="grid" x1="0" x2="${W}" y1="${H - bottom}" y2="${H - bottom}"/>` +
        `<text class="empty-t" x="0" y="${H - bottom - 14}">No ${what(2)} in the last 90 days.</text>`;
      svg.innerHTML = out;
      svg.setAttribute("aria-label", `Per day: no ${what(2)} in the last 90 days.`);
      dayGeom.n = 0;
      renderDayRows(vals, cores);
      return;
    }
    const ymax = niceMax(max);
    const left = Math.max(28, String(fmt(ymax)).length * 7.5 + 8), plotW = W - left, plotH = H - top - bottom;
    const slot = plotW / n;
    const gap = slot >= 5 ? 2 : slot >= 3 ? 1 : 0.5;
    Object.assign(dayGeom, { left, slot, n, top, plotH });
    for (const f of Number.isInteger(ymax / 2) ? [0, 0.5, 1] : [0, 1]) {
      const y = Math.round(top + plotH * (1 - f)) + 0.5;
      out += `<line class="grid" x1="${left}" x2="${W}" y1="${y}" y2="${y}"/>`;
      out += `<text class="axis-t" x="${left - 8}" y="${y + 4}" text-anchor="end">${fmt(ymax * f)}</text>`;
    }
    const base = top + plotH, wBar = (slot - gap).toFixed(2);
    vals.forEach((v, i) => {
      if (!v) return;
      const inside = i >= n - inWin;
      const x = (left + i * slot + gap / 2).toFixed(2);
      const h = Math.max(1, (v / ymax) * plotH);
      const hc = cores[i] ? Math.max(1, (Math.min(cores[i], v) / ymax) * plotH) : 0;
      const split = hc && h - hc >= 2 ? 1 : 0; // a hair of paper between the two blocks
      if (h - hc > 0.5) out += `<rect class="${inside ? ink[0] : ink[1]}" x="${x}" y="${(base - h).toFixed(2)}" width="${wBar}" height="${(h - hc - split).toFixed(2)}"/>`;
      if (hc) out += `<rect class="${inside ? "in-t" : "out-t"}" x="${x}" y="${(base - hc).toFixed(2)}" width="${wBar}" height="${hc.toFixed(2)}"/>`;
    });
    let lastLabel = -Infinity;
    days.forEach((d, i) => {
      if (d.day.slice(8) !== "01") return;
      const x = left + i * slot;
      if (x - lastLabel < 36) return;
      lastLabel = x;
      out += `<line class="grid" x1="${x.toFixed(1)}" x2="${x.toFixed(1)}" y1="${base}" y2="${base + 5}"/>`;
      out += `<text class="axis-t" x="${(x + 3).toFixed(1)}" y="${H - 6}">${monthFmt.format(Date.parse(d.day))}</text>`;
    });
    out += `<line class="cursor" id="days-cursor" y1="${top}" y2="${base}" x1="-10" x2="-10" visibility="hidden"/>`;
    svg.innerHTML = out;
    const total = vals.reduce((a, b) => a + b, 0);
    svg.setAttribute("aria-label", `${what(2)[0].toUpperCase() + what(2).slice(1)} per day over the last 90 days: ${fmt(total)} in all, ${fmt(max)} on the busiest day. Arrow keys step through the days; the table below lists each one.`);
    renderDayRows(vals, cores);
  }
  function renderDayRows(vals, cores) {
    const body = $("#days-rows");
    body.textContent = "";
    const col = what(2);
    $("#days-col").textContent = col[0].toUpperCase() + col.slice(1);
    $("#days-col2").hidden = !showsCore();
    const days = state.data.daily;
    for (let i = days.length - 1; i >= 0; i--) {
      const tr = el("tr");
      tr.append(el("td", null, dayFmt.format(Date.parse(days[i].day))), el("td", "num", fmt(vals[i])));
      if (showsCore()) tr.append(el("td", "num", fmt(cores[i])));
      body.append(tr);
    }
  }
  function showDay(i) {
    const tip = $("#days-tip"), cur = document.getElementById("days-cursor");
    if (i == null || !dayGeom.n || !cur) { tip.hidden = true; if (cur) cur.setAttribute("visibility", "hidden"); return; }
    const d = state.data.daily[i];
    const x = dayGeom.left + (i + 0.5) * dayGeom.slot;
    cur.setAttribute("x1", x); cur.setAttribute("x2", x); cur.setAttribute("visibility", "visible");
    tip.textContent = "";
    const v = dayVal(d), c = dayCore(d);
    tip.append(el("span", "tip-name", dayFmt.format(Date.parse(d.day))), el("b", null, fmt(v)), el("span", null, what(v)));
    if (!state.kind && !state.trip && v) tip.append(el("span", "tip-line", topKinds(d, 3).map((k) => `${KIND[k][0]} ${fmt(d.kinds[k])}`).join(", ")));
    if (c) tip.append(el("span", "tip-line tip-trip", `${fmt(c)} by ${plural(c, "tripwire", "tripwires")}`));
    tip.hidden = false;
    const W = $("#days").clientWidth;
    const tw = tip.offsetWidth;
    tip.style.left = `${Math.max(0, Math.min(W - tw, x + 12 > W - tw ? x - tw - 12 : x + 12))}px`;
    tip.style.top = "0px";
    state.dayCursor = i;
  }
  function wireDays() {
    const svg = $("#days");
    const at = (e) => {
      const b = svg.getBoundingClientRect();
      const i = Math.floor((e.clientX - b.left - dayGeom.left) / dayGeom.slot);
      return i >= 0 && i < dayGeom.n ? i : null;
    };
    svg.addEventListener("pointermove", (e) => showDay(at(e)));
    svg.addEventListener("pointerleave", () => showDay(null));
    svg.addEventListener("blur", () => showDay(null));
    svg.addEventListener("keydown", (e) => {
      if (!dayGeom.n) return;
      const last = dayGeom.n - 1;
      let i = state.dayCursor ?? last;
      if (e.key === "ArrowLeft") i = Math.max(0, i - 1);
      else if (e.key === "ArrowRight") i = Math.min(last, i + 1);
      else if (e.key === "Home") i = 0;
      else if (e.key === "End") i = last;
      else return;
      e.preventDefault();
      showDay(i);
    });
    svg.addEventListener("focus", () => showDay(state.dayCursor ?? dayGeom.n - 1));
  }

  // --- Countries table ---------------------------------------------------------
  function renderCountries() {
    const body = $("#country-rows");
    body.textContent = "";
    const list = rows();
    const shown = state.showAll ? list : list.slice(0, 12);
    const col = what(2);
    $("#countries-cap").textContent = `${col[0].toUpperCase() + col.slice(1)} by country ${WIN[state.win].phrase}`;
    $("#countries-col").textContent = state.trip ? "Sprung" : "Caught";
    $("#countries-col2").hidden = !showsCore();
    $(".country-table th.mostly").textContent = state.trip || state.kind === "stealer" ? "Mostly by" : "Mostly";
    for (const { cc, e, v } of shown) {
      const tr = el("tr");
      const th = el("th");
      th.scope = "row";
      if (state.world?.c[cc]?.p) {
        const b = el("button", "c-btn", nameOf(cc));
        b.type = "button";
        b.setAttribute("aria-label", `${nameOf(cc)}: show on the map`);
        b.addEventListener("click", () => {
          stopReplay(true);
          pin(cc);
          $("#plate").scrollIntoView({ behavior: reduced.matches ? "auto" : "smooth", block: "center" });
          stamps.get(cc)?.g.focus({ preventScroll: true });
        });
        th.append(b);
      } else th.append(el("span", "c-plain", nameOf(cc)));
      tr.append(th, el("td", "num", fmt(v)));
      if (showsCore()) tr.append(el("td", "num", fmt(coreOf(e))));
      const byTrip = state.trip || state.kind === "stealer";
      const mostly = byTrip ? topTrips(e, 2).map((t) => TRIP[t][0]) : topKinds(e, 2).map((k) => KIND[k][0]);
      tr.append(el("td", "mostly", mostly.join(", ")));
      body.append(tr);
    }
    const empty = $("#countries-empty");
    empty.hidden = list.length > 0;
    empty.textContent = `No ${what(2)} ${WIN[state.win].phrase}.`;
    const more = $("#countries-more");
    more.hidden = list.length <= 12;
    more.textContent = state.showAll ? "Show the top 12" : `Show all ${list.length}`;
  }

  // --- Wiring ------------------------------------------------------------------
  function renderAll() {
    renderHero();
    renderLists();
    if (state.world && !R.playing) renderStamps();
    renderPin();
    renderEmptyTag();
    renderReplayUI();
    renderDays();
    renderCountries();
  }
  function setWindow(w) {
    state.win = w;
    document.querySelector(`.windows input[value="${w}"]`).checked = true;
    stopReplay(false);
    renderAll();
  }
  function setFilter(kind, trip) {
    const replaying = R.playing;
    const focused = document.activeElement?.dataset?.f;
    Object.assign(state, { kind, trip });
    stopReplay(false);
    renderAll();
    if (focused) document.querySelector(`.kind[data-f="${focused}"]`)?.focus();
    if (replaying) startReplay();
  }

  function init(data, world) {
    state.data = usable(data) ? data : emptyData();
    state.world = world && world.c ? world : null;
    if (!usable(data)) {
      const n = $("#notice");
      n.textContent = "The latest counts didn't load. Reload the page to try again.";
      n.hidden = false;
    }
    if (!state.world) $("#plate").hidden = true;
    state.win = state.data.windows.today.total > 0 || !(state.data.windows["7d"].total > 0) ? "today" : "7d";
    document.querySelector(`.windows input[value="${state.win}"]`).checked = true;
    document.querySelectorAll(".windows input").forEach((i) => i.addEventListener("change", () => setWindow(i.value)));
    $("#countries-more").addEventListener("click", () => { state.showAll = !state.showAll; renderCountries(); });
    $("#replay-btn").addEventListener("click", () => {
      if (R.playing) return stopReplay(true);
      if (state.win !== "today") setWindow("today");
      pin(null);
      startReplay();
    });
    for (const k of KINDS) $("#kind-defs").append(el("dt", null, KIND[k][0]), el("dd", null, KIND[k][1]));
    for (const t of TRIPS) $("#trip-defs").append(el("dt", null, TRIP[t][0]), el("dd", null, TRIP[t][2]));
    if (state.world) buildMap();
    wireDays();
    renderUpdated();
    renderAll();
    if (state.win === "today") startReplay();
    let lastW = 0;
    new ResizeObserver(() => {
      const w = document.documentElement.clientWidth;
      if (w === lastW) return;
      lastW = w;
      renderHero();
      renderDays();
      if (state.world && !R.playing) renderStamps();
    }).observe(document.body);
    reduced.addEventListener?.("change", () => { stopReplay(true); renderReplayUI(); });
  }

  grain();
  const get = (url) => fetch(url, { cache: "no-cache" }).then((r) => (r.ok ? r.json() : null)).catch(() => null);
  Promise.all([get(isDemo ? "data/demo-stats.json" : "data/stats.json"), get("assets/world.json")]).then(([d, w]) => init(d, w));
})();
