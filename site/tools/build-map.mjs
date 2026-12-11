// Builds site/assets/world.json: country outlines as SVG path data, keyed by
// ISO 3166-1 alpha-2, in the Equal Earth projection.
//
// Source: Natural Earth 1:110m Admin 0 countries (public domain,
// naturalearthdata.com), via the TopoJSON in the world-atlas npm package
// v2 (countries-110m.json; packaging (c) Michael Bostock, ISC licence).
// Fetch it once, outside the repo, and treat it as data only:
//
//   mkdir /tmp/wa && cd /tmp/wa && npm pack world-atlas@2 && tar xzf world-atlas-*.tgz
//   node site/tools/build-map.mjs /tmp/wa/package/countries-110m.json
//
// Plain Node, no dependencies. Antarctica is left off. Places too small for
// the 1:110m set (Singapore, Hong Kong, ...) get a point and no outline.

import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const src = process.argv[2];
if (!src) {
  console.error("usage: node build-map.mjs path/to/countries-110m.json");
  process.exit(2);
}
const out = fileURLToPath(new URL("../assets/world.json", import.meta.url));
const W = 1000; // viewBox width; height follows from the projection

// ISO 3166-1 numeric -> alpha-2.
const ISO = Object.fromEntries(
  ("004AF 008AL 010AQ 012DZ 016AS 020AD 024AO 028AG 031AZ 032AR 036AU 040AT 044BS 048BH 050BD " +
   "051AM 052BB 056BE 060BM 064BT 068BO 070BA 072BW 074BV 076BR 084BZ 086IO 090SB 092VG 096BN " +
   "100BG 104MM 108BI 112BY 116KH 120CM 124CA 132CV 136KY 140CF 144LK 148TD 152CL 156CN 158TW " +
   "162CX 166CC 170CO 174KM 175YT 178CG 180CD 184CK 188CR 191HR 192CU 196CY 203CZ 204BJ 208DK " +
   "212DM 214DO 218EC 222SV 226GQ 231ET 232ER 233EE 234FO 238FK 239GS 242FJ 246FI 248AX 250FR " +
   "254GF 258PF 260TF 262DJ 266GA 268GE 270GM 275PS 276DE 288GH 292GI 296KI 300GR 304GL 308GD " +
   "312GP 316GU 320GT 324GN 328GY 332HT 334HM 336VA 340HN 344HK 348HU 352IS 356IN 360ID 364IR " +
   "368IQ 372IE 376IL 380IT 384CI 388JM 392JP 398KZ 400JO 404KE 408KP 410KR 414KW 417KG 418LA " +
   "422LB 426LS 428LV 430LR 434LY 438LI 440LT 442LU 446MO 450MG 454MW 458MY 462MV 466ML 470MT " +
   "474MQ 478MR 480MU 484MX 492MC 496MN 498MD 499ME 500MS 504MA 508MZ 512OM 516NA 520NR 524NP " +
   "528NL 531CW 533AW 534SX 535BQ 540NC 548VU 554NZ 558NI 562NE 566NG 570NU 574NF 578NO 580MP " +
   "581UM 583FM 584MH 585PW 586PK 591PA 598PG 600PY 604PE 608PH 612PN 616PL 620PT 624GW 626TL " +
   "630PR 634QA 638RE 642RO 643RU 646RW 652BL 654SH 659KN 660AI 662LC 663MF 666PM 670VC 674SM " +
   "678ST 682SA 686SN 688RS 690SC 694SL 702SG 703SK 704VN 705SI 706SO 710ZA 716ZW 724ES 728SS " +
   "729SD 732EH 740SR 744SJ 748SZ 752SE 756CH 760SY 762TJ 764TH 768TG 772TK 776TO 780TT 784AE " +
   "788TN 792TR 795TM 796TC 798TV 800UG 804UA 807MK 818EG 826GB 831GG 832JE 833IM 834TZ 840US " +
   "850VI 854BF 858UY 860UZ 862VE 876WF 882WS 887YE 894ZM")
    .split(" ").map((s) => [s.slice(0, 3), s.slice(3)]),
);
// Features Natural Earth ships without an ISO number.
const BY_NAME = { Kosovo: "XK", "N. Cyprus": "CY", Somaliland: "SO" };

// Small places with no outline at 1:110m: [lon, lat].
const POINTS = {
  SG: [103.82, 1.35], HK: [114.17, 22.32], MO: [113.55, 22.17], BH: [50.56, 26.07],
  MT: [14.44, 35.9], MU: [57.55, -20.3], MV: [73.5, 3.2], AD: [1.6, 42.55],
  MC: [7.42, 43.74], LI: [9.55, 47.16], SM: [12.46, 43.94], BB: [-59.55, 13.17],
  SC: [55.45, -4.62], IM: [-4.55, 54.23], JE: [-2.13, 49.21], GG: [-2.58, 49.45],
  GI: [-5.35, 36.14], FO: [-6.9, 62.0], KY: [-81.25, 19.3], BM: [-64.75, 32.3],
  GU: [144.79, 13.44], RE: [55.53, -21.12], MQ: [-61.02, 14.64], GP: [-61.55, 16.25],
  CW: [-68.95, 12.17], AW: [-69.97, 12.52], LC: [-60.98, 13.9], AG: [-61.8, 17.07],
};

// Where the widest-span rule picks the wrong part of a country: [lon, lat].
const LABEL = { MY: [102.0, 4.2] };

// Equal Earth (Šavrič, Patterson, Jenny 2018), unit sphere.
const A1 = 1.340264, A2 = -0.081106, A3 = 0.000893, A4 = 0.003796, M = Math.sqrt(3) / 2;
function project([lon, lat]) {
  const l = (lon * Math.PI) / 180;
  const t = Math.asin(M * Math.sin((lat * Math.PI) / 180));
  const t2 = t * t, t6 = t2 * t2 * t2;
  const x = (l * Math.cos(t)) / (M * (A1 + 3 * A2 * t2 + t6 * (7 * A3 + 9 * A4 * t2)));
  const y = t * (A1 + A2 * t2 + t6 * (A3 + A4 * t2));
  return [x, -y];
}

// --- TopoJSON decoding -------------------------------------------------------
const topo = JSON.parse(readFileSync(src, "utf8"));
const { scale: [sx, sy], translate: [tx, ty] } = topo.transform;
const arcs = topo.arcs.map((arc) => {
  let x = 0, y = 0;
  return arc.map(([dx, dy]) => [(x += dx) * sx + tx, (y += dy) * sy + ty]);
});
function ring(indices) {
  const pts = [];
  for (const i of indices) {
    const a = i < 0 ? arcs[~i].slice().reverse() : arcs[i];
    pts.push(...(pts.length ? a.slice(1) : a)); // arcs share end points
  }
  return pts;
}
// A ring that runs over the 180th meridian (Russia's far east, Fiji) would draw
// an edge across the whole map; cut it into its east and west halves instead.
function splitAtAntimeridian(r) {
  if (!r.some((p, i) => i && Math.abs(p[0] - r[i - 1][0]) > 180)) return [r];
  return [r.filter((p) => p[0] > 0), r.filter((p) => p[0] < 0)]
    .filter((part) => part.length > 2)
    .map((part) => [...part, part[0]]);
}
function polygons(geom) {
  const polys = geom.type === "Polygon" ? [geom.arcs] : geom.type === "MultiPolygon" ? geom.arcs : [];
  return polys.flatMap((p) => {
    const [outer, ...holes] = p.map(ring);
    const parts = splitAtAntimeridian(outer);
    return parts.map((o, i) => (i ? [o] : [o, ...holes]));
  });
}

// --- Projection, bounds ------------------------------------------------------
const countries = {}; // code -> list of polygons (rings of projected points)
for (const g of topo.objects.countries.geometries) {
  const code = g.id ? ISO[g.id] : BY_NAME[g.properties.name];
  if (!code) throw new Error(`no ISO code for ${g.id} ${g.properties.name}`);
  if (code === "AQ") continue;
  (countries[code] ??= []).push(...polygons(g).map((p) => p.map((r) => r.map(project))));
}
let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
for (const polys of Object.values(countries))
  for (const p of polys) for (const [x, y] of p[0]) {
    x0 = Math.min(x0, x); x1 = Math.max(x1, x); y0 = Math.min(y0, y); y1 = Math.max(y1, y);
  }
const k = W / (x1 - x0);
const H = Math.ceil((y1 - y0) * k);
const fit = ([x, y]) => [(x - x0) * k, (y - y0) * k];
const r1 = (n) => Math.round(n * 10) / 10;

// --- Path data: relative moves at 0.1 unit, duplicate points dropped ---------
function pathData(polys) {
  let d = "";
  for (const poly of polys)
    for (const r of poly) {
      const pts = [];
      for (const p of r) {
        const q = fit(p).map((n) => Math.round(n * 10));
        const last = pts[pts.length - 1];
        if (!last || last[0] !== q[0] || last[1] !== q[1]) pts.push(q);
      }
      if (pts.length < 4) continue;
      let [px, py] = pts[0];
      d += `M${px / 10} ${py / 10}l`;
      let seg = "";
      for (const [x, y] of pts.slice(1, -1)) {
        const dx = (x - px) / 10, dy = (y - py) / 10;
        seg += (dx < 0 || !seg ? "" : " ") + dx + (dy < 0 ? "" : " ") + dy;
        px = x; py = y;
      }
      d += seg + "z";
    }
  return d;
}

// --- Label point: middle of the widest span across the largest polygon ------
function area(r) {
  let a = 0;
  for (let i = 0, j = r.length - 1; i < r.length; j = i++) a += r[j][0] * r[i][1] - r[i][0] * r[j][1];
  return a / 2;
}
function labelPoint(polys) {
  const outer = polys.map((p) => p[0].map(fit)).sort((a, b) => Math.abs(area(b)) - Math.abs(area(a)))[0];
  const ys = outer.map((p) => p[1]);
  const top = Math.min(...ys), bottom = Math.max(...ys);
  let best = null;
  for (let f = 0.3; f <= 0.71; f += 0.05) {
    const y = top + (bottom - top) * f;
    const xs = [];
    for (let i = 0, j = outer.length - 1; i < outer.length; j = i++) {
      const [ax, ay] = outer[j], [bx, by] = outer[i];
      if ((ay > y) !== (by > y)) xs.push(ax + ((y - ay) * (bx - ax)) / (by - ay));
    }
    xs.sort((a, b) => a - b);
    for (let i = 0; i + 1 < xs.length; i += 2) {
      // favour spans near the vertical middle a little
      const w = (xs[i + 1] - xs[i]) * (1 - Math.abs(f - 0.5));
      if (!best || w > best.w) best = { w, x: (xs[i] + xs[i + 1]) / 2, y };
    }
  }
  return [r1(best.x), r1(best.y)];
}

const c = {};
for (const code of Object.keys(countries).sort())
  c[code] = { d: pathData(countries[code]), p: LABEL[code] ? fit(project(LABEL[code])).map(r1) : labelPoint(countries[code]) };
for (const [code, ll] of Object.entries(POINTS))
  if (!c[code]) c[code] = { p: fit(project(ll)).map(r1) };

const json = JSON.stringify({ w: W, h: H, c });
writeFileSync(out, json + "\n");
const outlines = Object.values(c).filter((v) => v.d).length;
console.log(`world.json: ${outlines} outlines, ${Object.keys(c).length - outlines} points, ${W}x${H}, ${(json.length / 1024).toFixed(1)} KB`);
