#!/usr/bin/env node
/**
 * Deterministically samples the 3D anatomical skull SDF (14,500 surface points),
 * Morton-sorts and delta-encodes them at 10-bit position + 8-bit octahedral normal
 * precision, and writes a gzip-compressed binary asset to public/assets/skull-points.v1.bin.
 *
 * Keeps startup WebGL geometry decoding around ~2ms instead of ~360ms of runtime
 * CPU raymarching on every page load.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const OUT_PATH = path.resolve(__dirname, "../public/assets/skull-points.v1.bin");
const SKULL_SURFACE_COUNT = 14500;
const POS_BOUND = 1.0;

function clamp(x, a, b) {
  return x < a ? a : x > b ? b : x;
}
function mix(a, b, t) {
  return a + (b - a) * t;
}
function smoothstep(e0, e1, x) {
  const t = clamp((x - e0) / (e1 - e0), 0, 1);
  return t * t * (3 - 2 * t);
}
function smin(a, b, k) {
  const h = Math.max(k - Math.abs(a - b), 0) / k;
  return Math.min(a, b) - h * h * k * 0.25;
}
function smax(a, b, k) {
  return -smin(-a, -b, k);
}
function sdSphere(px, py, pz, cx, cy, cz, r) {
  return Math.hypot(px - cx, py - cy, pz - cz) - r;
}
function sdEllipsoid(px, py, pz, cx, cy, cz, rx, ry, rz) {
  const x = px - cx;
  const y = py - cy;
  const z = pz - cz;
  const k0 = Math.hypot(x / rx, y / ry, z / rz);
  const k1 = Math.hypot(x / (rx * rx), y / (ry * ry), z / (rz * rz));
  return k0 < 1e-6 ? -Math.min(rx, ry, rz) : (k0 * (k0 - 1.0)) / k1;
}
function sdRoundBox(px, py, pz, cx, cy, cz, bx, by, bz, r) {
  const qx = Math.abs(px - cx) - bx;
  const qy = Math.abs(py - cy) - by;
  const qz = Math.abs(pz - cz) - bz;
  return (
    Math.hypot(Math.max(qx, 0), Math.max(qy, 0), Math.max(qz, 0)) +
    Math.min(Math.max(qx, qy, qz), 0) -
    r
  );
}
function sdCapsule(px, py, pz, ax, ay, az, bx, by, bz, r) {
  const pax = px - ax;
  const pay = py - ay;
  const paz = pz - az;
  const bax = bx - ax;
  const bay = by - ay;
  const baz = bz - az;
  const h = clamp(
    (pax * bax + pay * bay + paz * baz) / (bax * bax + bay * bay + baz * baz),
    0,
    1,
  );
  return Math.hypot(pax - bax * h, pay - bay * h, paz - baz * h) - r;
}

function skullSDF(px, py, pz) {
  const ax = Math.abs(px);

  let d = sdEllipsoid(ax, py, pz, 0.0, 0.3, -0.09, 0.65, 0.62, 0.76);
  d = smin(d, sdEllipsoid(ax, py, pz, 0.25, 0.34, -0.2, 0.45, 0.45, 0.54), 0.2);
  d = smin(d, sdEllipsoid(ax, py, pz, 0.0, 0.33, 0.14, 0.54, 0.45, 0.48), 0.16);
  d = smin(d, sdEllipsoid(ax, py, pz, 0.0, 0.04, -0.35, 0.45, 0.36, 0.44), 0.18);
  d = smax(d, -sdEllipsoid(ax, py, pz, 0.7, 0.18, 0.17, 0.25, 0.32, 0.34), 0.13);

  d = smin(d, sdCapsule(ax, py, pz, 0.04, 0.21, 0.5, 0.45, 0.17, 0.36, 0.095), 0.09);
  d = smax(d, -sdSphere(ax, py, pz, 0.0, 0.18, 0.585, 0.065), 0.045);

  d = smin(d, sdEllipsoid(ax, py, pz, 0.0, -0.1, 0.28, 0.47, 0.35, 0.37), 0.11);
  d = smin(d, sdEllipsoid(ax, py, pz, 0.39, -0.1, 0.38, 0.19, 0.14, 0.17), 0.075);
  d = smin(d, sdCapsule(ax, py, pz, 0.44, -0.11, 0.33, 0.56, -0.12, -0.05, 0.065), 0.065);

  d = smax(d, -sdEllipsoid(ax, py, pz, 0.47, -0.32, 0.26, 0.23, 0.18, 0.29), 0.085);
  d = smax(d, -sdEllipsoid(ax, py, pz, 0.37, -0.1, 0.05, 0.13, 0.18, 0.2), 0.04);

  d = smin(d, sdEllipsoid(ax, py, pz, 0.0, -0.3, 0.39, 0.29, 0.16, 0.24), 0.075);

  const toothAngle = Math.atan2(px, pz - 0.28);
  const dentalR = Math.hypot(ax / 0.255, (pz - 0.35) / 0.235);
  const upperTeethBand = Math.max(
    Math.abs(dentalR - 0.92) * 0.22 - 0.046,
    Math.abs(py + 0.445) - 0.072,
  );
  d = smin(
    d,
    Math.max(upperTeethBand, 0.22 - pz) + Math.cos(toothAngle * 14.0) * 0.012,
    0.022,
  );

  d = smin(d, sdCapsule(ax, py, pz, 0.0, 0.15, 0.53, 0.0, 0.01, 0.6, 0.052), 0.045);

  const ex = ax - 0.24;
  const ey = py - 0.04;
  const ez = pz - 0.47;
  const rex = ex * 0.98877 - ey * 0.14944;
  const rey = ex * 0.14944 + ey * 0.98877;
  d = smax(d, -sdRoundBox(rex, rey, ez, 0, 0, 0, 0.132, 0.102, 0.25, 0.052), 0.03);
  const rimDist = Math.hypot(rex / 0.192, rey / 0.152) - 1.0;
  d = smin(d, Math.hypot(rimDist * 0.16, ez - 0.088) - 0.032, 0.026);
  d = smax(d, -sdRoundBox(rex, rey, ez, 0, 0, -0.02, 0.125, 0.095, 0.26, 0.045), 0.014);

  const ny = py + 0.135;
  const nasalWidth = mix(0.026, 0.098, smoothstep(0.12, -0.09, ny));
  const nasalCutL = sdEllipsoid(
    ax,
    py,
    pz,
    nasalWidth * 0.52,
    -0.16,
    0.52,
    nasalWidth * 0.8,
    0.118,
    0.26,
  );
  const nasalCutTop = sdCapsule(ax, py, pz, 0.0, -0.02, 0.55, 0.0, -0.18, 0.52, 0.049);
  let nasalCavity = smin(nasalCutL, nasalCutTop, 0.026);
  nasalCavity = smax(
    nasalCavity,
    -sdRoundBox(ax, py, pz, 0.0, -0.14, 0.46, 0.009, 0.105, 0.15, 0.004),
    0.005,
  );
  d = smax(d, -nasalCavity, 0.013);

  const jawDrop = -0.055;
  let jaw = sdEllipsoid(ax, py - jawDrop, pz, 0.0, -0.66, 0.44, 0.2, 0.095, 0.13);
  jaw = smin(
    jaw,
    sdCapsule(ax, py - jawDrop, pz, 0.12, -0.65, 0.41, 0.38, -0.54, 0.07, 0.082),
    0.068,
  );
  jaw = smin(
    jaw,
    sdCapsule(ax, py - jawDrop, pz, 0.38, -0.52, 0.06, 0.42, -0.15, -0.01, 0.064),
    0.055,
  );
  const lDentalR = Math.hypot(ax / 0.235, (pz - 0.34) / 0.215);
  const lowerTeethBand = Math.max(
    Math.abs(lDentalR - 0.9) * 0.2 - 0.04,
    Math.abs(py - jawDrop + 0.545) - 0.054,
  );
  jaw = smin(
    jaw,
    Math.max(lowerTeethBand, 0.24 - pz) + Math.cos(toothAngle * 14.0) * 0.011,
    0.018,
  );
  jaw = smax(jaw, -sdEllipsoid(ax, py - jawDrop, pz, 0.0, -0.5, 0.22, 0.26, 0.18, 0.25), 0.038);

  d = Math.min(d, jaw);
  d = smax(d, -sdRoundBox(ax, py, pz, 0.0, -0.525, 0.44, 0.38, 0.028, 0.28, 0.006), 0.008);

  const crackCurve =
    px - 0.15 - 0.14 * Math.sin(py * 5.4 + 0.5) - 0.035 * Math.sin(py * 21.0);
  if (py > 0.14 && pz > -0.18) {
    d = smax(d, -Math.max(Math.abs(crackCurve) - 0.014, 0.14 - py), 0.005);
  }
  return d;
}

function skullNormal(x, y, z) {
  const e = 0.004;
  const d1 = skullSDF(x + e, y - e, z - e);
  const d2 = skullSDF(x - e, y - e, z + e);
  const d3 = skullSDF(x - e, y + e, z - e);
  const d4 = skullSDF(x + e, y + e, z + e);
  const nx = d1 - d2 - d3 + d4;
  const ny = -d1 - d2 + d3 + d4;
  const nz = -d1 + d2 - d3 + d4;
  const l = Math.hypot(nx, ny, nz) || 1;
  return [nx / l, ny / l, nz / l];
}

function skullAO(x, y, z, nx, ny, nz) {
  const s1 = 0.072;
  const s2 = 0.165;
  const occ =
    Math.max(0, s1 - skullSDF(x + nx * s1, y + ny * s1, z + nz * s1)) +
    Math.max(0, s2 - skullSDF(x + nx * s2, y + ny * s2, z + nz * s2)) * 0.55;
  const inOrbit =
    Math.abs(x) > 0.1 &&
    Math.abs(x) < 0.39 &&
    y > -0.08 &&
    y < 0.18 &&
    z < 0.43 &&
    z > 0.1
      ? smoothstep(0.43, 0.3, z)
      : 0;
  const inNasal =
    Math.abs(x) < 0.1 && y > -0.25 && y < -0.01 && z < 0.5 && z > 0.14
      ? smoothstep(0.5, 0.37, z)
      : 0;
  return clamp(1.0 - occ * 2.4, 0.03, 1.0) * (1.0 - Math.max(inOrbit, inNasal) * 0.96);
}

function part1by2(n) {
  n &= 0x3ff;
  n = (n ^ (n << 16)) & 0xff0000ff;
  n = (n ^ (n << 8)) & 0x0300f00f;
  n = (n ^ (n << 4)) & 0x030c30c3;
  n = (n ^ (n << 2)) & 0x09249249;
  return n;
}

function octEncode(nx, ny, nz) {
  const s = Math.abs(nx) + Math.abs(ny) + Math.abs(nz) || 1;
  let ox = nx / s;
  let oy = ny / s;
  if (nz < 0) {
    const tx = (1 - Math.abs(oy)) * (ox >= 0 ? 1 : -1);
    const ty = (1 - Math.abs(ox)) * (oy >= 0 ? 1 : -1);
    ox = tx;
    oy = ty;
  }
  return [
    clamp(Math.round((ox * 0.5 + 0.5) * 255), 0, 255),
    clamp(Math.round((oy * 0.5 + 0.5) * 255), 0, 255),
  ];
}

let seed = 420203;
const rand = () => {
  seed = (seed * 1664525 + 1013904223) >>> 0;
  return seed / 4294967296;
};

const pts = [];
let attempts = 0;
const maxAttempts = SKULL_SURFACE_COUNT * 5;

while (pts.length < SKULL_SURFACE_COUNT && attempts < maxAttempts) {
  attempts++;
  let x;
  let y;
  let z;
  if (pts.length < SKULL_SURFACE_COUNT * 0.78) {
    const u = (rand() * 2 - 1) * 0.76;
    const v = (rand() * 2 - 1) * 0.94 + 0.03;
    const ang = (rand() * 2 - 1) * 1.08;
    const ca = Math.cos(ang);
    const sa = Math.sin(ang);
    const ox = u * ca + 1.22 * sa;
    const oy = v;
    const oz = -u * sa + 1.22 * ca;
    const dx = -sa;
    const dz = -ca;
    let t = 0.12;
    let hit = false;
    for (let s = 0; s < 22; s++) {
      const px = ox + dx * t;
      const pz = oz + dz * t;
      const dist = skullSDF(px, oy, pz);
      if (Math.abs(dist) < 0.006) {
        x = px;
        y = oy;
        z = pz;
        hit = true;
        break;
      }
      if (dist > 1.85 || t > 2.3) break;
      t += Math.max(dist * 0.95, 0.014);
    }
    if (!hit) continue;
  } else {
    const th = rand() * Math.PI * 2;
    const cz = rand() * 2 - 1;
    const sr = Math.sqrt(1 - cz * cz);
    let px = sr * Math.cos(th) * 0.82;
    let py = cz * 0.92 + 0.03;
    let pz = sr * Math.sin(th) * 0.9;
    let ok = false;
    for (let k = 0; k < 6; k++) {
      const dist = skullSDF(px, py, pz);
      if (Math.abs(dist) < 0.007) {
        ok = true;
        break;
      }
      const [nx, ny, nz] = skullNormal(px, py, pz);
      px -= nx * dist * 0.9;
      py -= ny * dist * 0.9;
      pz -= nz * dist * 0.9;
    }
    if (!ok) continue;
    x = px;
    y = py;
    z = pz;
  }

  const [nx, ny, nz] = skullNormal(x, y, z);
  const ao = skullAO(x, y, z, nx, ny, nz);
  const crackCurve =
    x - 0.15 - 0.14 * Math.sin(y * 5.4 + 0.5) - 0.035 * Math.sin(y * 21.0);
  const nearCrack =
    y > 0.14 && z > -0.18 ? smoothstep(0.068, 0.006, Math.abs(crackCurve)) : 0;
  const jawErode = smoothstep(-0.28, -0.8, y);
  const rightDrop = smoothstep(0.1, 0.56, x) * smoothstep(0.04, -0.66, y);
  const fracture = clamp(
    Math.max(nearCrack * 1.0, jawErode * 0.94, rightDrop * 0.98),
    0,
    1,
  );
  const roleBits = rightDrop > 0.08 && rand() < rightDrop * 0.88 ? 1 : nearCrack > 0.36 ? 2 : 0;
  // Match original rand() consumption (phase is regenerated at load time)
  rand();

  const qx = clamp(Math.round(((x + POS_BOUND) / (2 * POS_BOUND)) * 1023), 0, 1023);
  const qy = clamp(Math.round(((y + POS_BOUND) / (2 * POS_BOUND)) * 1023), 0, 1023);
  const qz = clamp(Math.round(((z + POS_BOUND) / (2 * POS_BOUND)) * 1023), 0, 1023);
  const [onx, ony] = octEncode(nx, ny, nz);
  const ao8 = clamp(Math.round(ao * 255), 0, 255);
  const frac6 = clamp(Math.round(fracture * 63), 0, 63);
  const fr = (roleBits << 6) | frac6;
  const morton = part1by2(qx) | (part1by2(qy) << 1) | (part1by2(qz) << 2);

  pts.push({ qx, qy, qz, onx, ony, ao8, fr, morton, x, y, z });
}

pts.sort((a, b) => a.morton - b.morton);

const n = pts.length;
const raw = Buffer.alloc(8 + n * 8);
raw.write("SKL1", 0, 4, "ascii");
raw.writeUInt32LE(n, 4);

const body = raw.subarray(8);
let px = 0;
let py = 0;
let pz = 0;
let pnx = 0;
let pny = 0;
let pao = 0;

for (let i = 0; i < n; i++) {
  const p = pts[i];
  const dx = (p.qx - px) & 1023;
  px = p.qx;
  const dy = (p.qy - py) & 1023;
  py = p.qy;
  const dz = (p.qz - pz) & 1023;
  pz = p.qz;
  body[i] = dx & 255;
  body[n + i] = dy & 255;
  body[2 * n + i] = dz & 255;
  body[3 * n + i] = ((dx >> 8) << 4) | ((dy >> 8) << 2) | (dz >> 8);
  body[4 * n + i] = (p.onx - pnx) & 255;
  pnx = p.onx;
  body[5 * n + i] = (p.ony - pny) & 255;
  pny = p.ony;
  body[6 * n + i] = (p.ao8 - pao) & 255;
  pao = p.ao8;
  body[7 * n + i] = p.fr;
}

const gz = zlib.gzipSync(raw, { level: 9, mtime: 0 });
fs.mkdirSync(path.dirname(OUT_PATH), { recursive: true });
fs.writeFileSync(OUT_PATH, gz);

console.log(
  `Wrote ${OUT_PATH} (${n} points, ${raw.length} B raw -> ${gz.length} B gzip)`,
);
