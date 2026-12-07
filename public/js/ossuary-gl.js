/**
 * cryptodoom — WebGL 2 Full-Environment Collapsing Cipher Ossuary Engine
 * Zero external dependencies. Three GPU draw calls per frame:
 *   1. Fullscreen volumetric cathedral light shafts & floor chasm haze
 *   2. Unified 3D line architecture (shattered elliptic-curve rings, receding
 *      sagging floor lattice, and multi-depth falling collapse rain)
 *   3. Unified 3D particle world (central anatomical SDF skull & waterfall,
 *      four flanking fractured stone-lattice monoliths & fault cascades,
 *      sweeping anatomical clavicles & ribcage arches, gathered floor ash,
 *      and close foreground bokeh embers)
 *
 * Whole-environment 3D camera parallax + gravitational shear wake on pointer
 * movement. Loaded lazily after text paint, never under prefers-reduced-motion,
 * capped at DPR <= 2, pauses off-screen/hidden, and stays strictly <= 0.65 Hz
 * (zero flashing, WCAG 2.3.1 safe).
 */

function clamp(x, a, b) { return x < a ? a : (x > b ? b : x); }
function mix(a, b, t) { return a + (b - a) * t; }
function smoothstep(e0, e1, x) {
  const t = clamp((x - e0) / (e1 - e0), 0, 1);
  return t * t * (3 - 2 * t);
}
function smin(a, b, k) {
  const h = Math.max(k - Math.abs(a - b), 0) / k;
  return Math.min(a, b) - h * h * k * 0.25;
}
function smax(a, b, k) { return -smin(-a, -b, k); }
function sdSphere(px, py, pz, cx, cy, cz, r) {
  return Math.hypot(px - cx, py - cy, pz - cz) - r;
}
function sdEllipsoid(px, py, pz, cx, cy, cz, rx, ry, rz) {
  const x = px - cx, y = py - cy, z = pz - cz;
  const k0 = Math.hypot(x / rx, y / ry, z / rz);
  const k1 = Math.hypot(x / (rx * rx), y / (ry * ry), z / (rz * rz));
  return k0 < 1e-6 ? -Math.min(rx, ry, rz) : k0 * (k0 - 1.0) / k1;
}
function sdRoundBox(px, py, pz, cx, cy, cz, bx, by, bz, r) {
  const qx = Math.abs(px - cx) - bx;
  const qy = Math.abs(py - cy) - by;
  const qz = Math.abs(pz - cz) - bz;
  return Math.hypot(Math.max(qx, 0), Math.max(qy, 0), Math.max(qz, 0)) + Math.min(Math.max(qx, qy, qz), 0) - r;
}
function sdCapsule(px, py, pz, ax, ay, az, bx, by, bz, r) {
  const pax = px - ax, pay = py - ay, paz = pz - az;
  const bax = bx - ax, bay = by - ay, baz = bz - az;
  const h = clamp((pax * bax + pay * bay + paz * baz) / (bax * bax + bay * bay + baz * baz), 0, 1);
  return Math.hypot(pax - bax * h, pay - bay * h, paz - baz * h) - r;
}

// Anatomical 3D Human Skull SDF (matches prototype/assets/skull-still.webp)
function skullSDF(px, py, pz) {
  const ax = Math.abs(px);

  let d = sdEllipsoid(ax, py, pz, 0.0, 0.30, -0.09, 0.65, 0.62, 0.76);
  d = smin(d, sdEllipsoid(ax, py, pz, 0.25, 0.34, -0.20, 0.45, 0.45, 0.54), 0.20);
  d = smin(d, sdEllipsoid(ax, py, pz, 0.0, 0.33, 0.14, 0.54, 0.45, 0.48), 0.16);
  d = smin(d, sdEllipsoid(ax, py, pz, 0.0, 0.04, -0.35, 0.45, 0.36, 0.44), 0.18);
  d = smax(d, -sdEllipsoid(ax, py, pz, 0.70, 0.18, 0.17, 0.25, 0.32, 0.34), 0.13);

  d = smin(d, sdCapsule(ax, py, pz, 0.04, 0.21, 0.50, 0.45, 0.17, 0.36, 0.095), 0.09);
  d = smax(d, -sdSphere(ax, py, pz, 0.0, 0.18, 0.585, 0.065), 0.045);

  d = smin(d, sdEllipsoid(ax, py, pz, 0.0, -0.10, 0.28, 0.47, 0.35, 0.37), 0.11);
  d = smin(d, sdEllipsoid(ax, py, pz, 0.39, -0.10, 0.38, 0.19, 0.14, 0.17), 0.075);
  d = smin(d, sdCapsule(ax, py, pz, 0.44, -0.11, 0.33, 0.56, -0.12, -0.05, 0.065), 0.065);

  d = smax(d, -sdEllipsoid(ax, py, pz, 0.47, -0.32, 0.26, 0.23, 0.18, 0.29), 0.085);
  d = smax(d, -sdEllipsoid(ax, py, pz, 0.37, -0.10, 0.05, 0.13, 0.18, 0.20), 0.04);

  d = smin(d, sdEllipsoid(ax, py, pz, 0.0, -0.30, 0.39, 0.29, 0.16, 0.24), 0.075);

  const toothAngle = Math.atan2(px, pz - 0.28);
  const dentalR = Math.hypot(ax / 0.255, (pz - 0.35) / 0.235);
  const upperTeethBand = Math.max(Math.abs(dentalR - 0.92) * 0.22 - 0.046, Math.abs(py + 0.445) - 0.072);
  d = smin(d, Math.max(upperTeethBand, 0.22 - pz) + Math.cos(toothAngle * 14.0) * 0.012, 0.022);

  d = smin(d, sdCapsule(ax, py, pz, 0.0, 0.15, 0.53, 0.0, 0.01, 0.60, 0.052), 0.045);

  const ex = ax - 0.24, ey = py - 0.04, ez = pz - 0.47;
  const rex = ex * 0.98877 - ey * 0.14944;
  const rey = ex * 0.14944 + ey * 0.98877;
  d = smax(d, -sdRoundBox(rex, rey, ez, 0, 0, 0, 0.132, 0.102, 0.25, 0.052), 0.030);
  const rimDist = Math.hypot(rex / 0.192, rey / 0.152) - 1.0;
  d = smin(d, Math.hypot(rimDist * 0.16, ez - 0.088) - 0.032, 0.026);
  d = smax(d, -sdRoundBox(rex, rey, ez, 0, 0, -0.02, 0.125, 0.095, 0.26, 0.045), 0.014);

  const ny = py + 0.135;
  const nasalWidth = mix(0.026, 0.098, smoothstep(0.12, -0.09, ny));
  const nasalCutL = sdEllipsoid(ax, py, pz, nasalWidth * 0.52, -0.16, 0.52, nasalWidth * 0.80, 0.118, 0.26);
  const nasalCutTop = sdCapsule(ax, py, pz, 0.0, -0.02, 0.55, 0.0, -0.18, 0.52, 0.049);
  let nasalCavity = smin(nasalCutL, nasalCutTop, 0.026);
  nasalCavity = smax(nasalCavity, -sdRoundBox(ax, py, pz, 0.0, -0.14, 0.46, 0.009, 0.105, 0.15, 0.004), 0.005);
  d = smax(d, -nasalCavity, 0.013);

  const jawDrop = -0.055;
  let jaw = sdEllipsoid(ax, py - jawDrop, pz, 0.0, -0.66, 0.44, 0.20, 0.095, 0.13);
  jaw = smin(jaw, sdCapsule(ax, py - jawDrop, pz, 0.12, -0.65, 0.41, 0.38, -0.54, 0.07, 0.082), 0.068);
  jaw = smin(jaw, sdCapsule(ax, py - jawDrop, pz, 0.38, -0.52, 0.06, 0.42, -0.15, -0.01, 0.064), 0.055);
  const lDentalR = Math.hypot(ax / 0.235, (pz - 0.34) / 0.215);
  const lowerTeethBand = Math.max(Math.abs(lDentalR - 0.90) * 0.20 - 0.040, Math.abs(py - jawDrop + 0.545) - 0.054);
  jaw = smin(jaw, Math.max(lowerTeethBand, 0.24 - pz) + Math.cos(toothAngle * 14.0) * 0.011, 0.018);
  jaw = smax(jaw, -sdEllipsoid(ax, py - jawDrop, pz, 0.0, -0.50, 0.22, 0.26, 0.18, 0.25), 0.038);

  d = Math.min(d, jaw);
  d = smax(d, -sdRoundBox(ax, py, pz, 0.0, -0.525, 0.44, 0.38, 0.028, 0.28, 0.006), 0.008);

  const crackCurve = px - 0.15 - 0.14 * Math.sin(py * 5.4 + 0.5) - 0.035 * Math.sin(py * 21.0);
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
  const s1 = 0.072, s2 = 0.165;
  const occ =
    Math.max(0, s1 - skullSDF(x + nx * s1, y + ny * s1, z + nz * s1)) +
    Math.max(0, s2 - skullSDF(x + nx * s2, y + ny * s2, z + nz * s2)) * 0.55;
  const inOrbit = (Math.abs(x) > 0.10 && Math.abs(x) < 0.39 && y > -0.08 && y < 0.18 && z < 0.43 && z > 0.10)
    ? smoothstep(0.43, 0.30, z) : 0;
  const inNasal = (Math.abs(x) < 0.10 && y > -0.25 && y < -0.01 && z < 0.50 && z > 0.14)
    ? smoothstep(0.50, 0.37, z) : 0;
  return clamp(1.0 - occ * 2.40, 0.03, 1.0) * (1.0 - Math.max(inOrbit, inNasal) * 0.96);
}

/**
 * Generates the unified 3D particle world asynchronously in <=20ms slices:
 *   roles 0..3: Central anatomical skull + waterfall + shearing jaw + cranial crack
 *   roles 4..5: Four flanking collapsing stone-lattice monoliths + fault cascades
 *   role 6:     Sweeping anatomical clavicles & 4-pair skeletal ribcage arches
 *   role 7:     Gathered floor ash drifts & smoldering embers
 *   role 8:     Close foreground out-of-focus bokeh ash & crimson embers
 */
function generateWorldAsync(cfg) {
  return new Promise((resolve) => {
    let seed = 420203;
    const rand = () => {
      seed = (seed * 1664525 + 1013904223) >>> 0;
      return seed / 4294967296;
    };

    const maxTotal =
      cfg.skullSurface +
      cfg.skullCascade +
      cfg.monolithTotal +
      cfg.monolithCascade +
      cfg.ribTotal +
      cfg.floorTotal +
      cfg.bokehTotal +
      512;

    const data = new Float32Array(maxTotal * 10);
    let written = 0;
    let attempts = 0;
    const maxSkullAttempts = cfg.skullSurface * 5;

    function pushPoint(x, y, z, nx, ny, nz, m0, m1, m2, role) {
      if (written >= maxTotal) return;
      const off = written * 10;
      data[off] = x; data[off + 1] = y; data[off + 2] = z;
      data[off + 3] = nx; data[off + 4] = ny; data[off + 5] = nz;
      data[off + 6] = m0; data[off + 7] = m1; data[off + 8] = m2; data[off + 9] = role;
      written++;
    }

    function step() {
      const start = performance.now();
      while (written < cfg.skullSurface && attempts < maxSkullAttempts && performance.now() - start < 20) {
        attempts++;
        let x, y, z;
        if (written < cfg.skullSurface * 0.78) {
          const u = (rand() * 2 - 1) * 0.76;
          const v = (rand() * 2 - 1) * 0.94 + 0.03;
          const ang = (rand() * 2 - 1) * 1.08;
          const ca = Math.cos(ang), sa = Math.sin(ang);
          const ox = u * ca + 1.22 * sa;
          const oy = v;
          const oz = -u * sa + 1.22 * ca;
          const dx = -sa, dz = -ca;
          let t = 0.12, hit = false;
          for (let s = 0; s < 22; s++) {
            const px = ox + dx * t, pz = oz + dz * t;
            const dist = skullSDF(px, oy, pz);
            if (Math.abs(dist) < 0.006) { x = px; y = oy; z = pz; hit = true; break; }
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
          let pz = sr * Math.sin(th) * 0.90;
          let ok = false;
          for (let k = 0; k < 6; k++) {
            const dist = skullSDF(px, py, pz);
            if (Math.abs(dist) < 0.007) { ok = true; break; }
            const [nx, ny, nz] = skullNormal(px, py, pz);
            px -= nx * dist * 0.90;
            py -= ny * dist * 0.90;
            pz -= nz * dist * 0.90;
          }
          if (!ok) continue;
          x = px; y = py; z = pz;
        }

        const [nx, ny, nz] = skullNormal(x, y, z);
        const ao = skullAO(x, y, z, nx, ny, nz);
        const crackCurve = x - 0.15 - 0.14 * Math.sin(y * 5.4 + 0.5) - 0.035 * Math.sin(y * 21.0);
        const nearCrack = (y > 0.14 && z > -0.18) ? smoothstep(0.068, 0.006, Math.abs(crackCurve)) : 0;
        const jawErode = smoothstep(-0.28, -0.80, y);
        const rightDrop = smoothstep(0.10, 0.56, x) * smoothstep(0.04, -0.66, y);
        const fracture = clamp(Math.max(nearCrack * 1.0, jawErode * 0.94, rightDrop * 0.98), 0, 1);

        const role = (rightDrop > 0.08 && rand() < rightDrop * 0.88) ? 2.0 : (nearCrack > 0.36 ? 3.0 : 0.0);
        pushPoint(x, y, z, nx, ny, nz, ao, fracture, rand(), role);
      }

      if (written < cfg.skullSurface && attempts < maxSkullAttempts) {
        requestAnimationFrame(step);
        return;
      }

      const actualSkullSurface = written;

      // Role 1: Heavy shedding waterfall pouring off fractured skull onto ash floor
      let cascadeWritten = 0;
      let guard = 0;
      while (cascadeWritten < cfg.skullCascade && guard < cfg.skullCascade * 8) {
        guard++;
        const srcIdx = Math.floor(rand() * actualSkullSurface);
        const sOff = srcIdx * 10;
        const frac = data[sOff + 7];
        if (rand() > frac * 0.94 + 0.10) continue;
        pushPoint(
          data[sOff] + (rand() - 0.5) * 0.025,
          data[sOff + 1],
          data[sOff + 2] + (rand() - 0.5) * 0.025,
          data[sOff + 3], data[sOff + 4], data[sOff + 5],
          Math.max(data[sOff + 6], 0.42),
          frac,
          rand(),
          1.0
        );
        cascadeWritten++;
      }

      // Roles 4 & 5: Four Flanking Sculpted Collapsing Stone-Lattice Monoliths
      const monolithSpecs = [
        { x: -1.68, z: -0.35, w: 0.27, h: 2.25, tilt: 0.22, crackY: 0.10, slope: 0.48, share: 0.30 },
        { x: -1.24, z: -1.28, w: 0.29, h: 2.50, tilt: -0.14, crackY: 0.34, slope: -0.38, share: 0.20 },
        { x: 1.66, z: -0.32, w: 0.27, h: 2.22, tilt: -0.23, crackY: 0.04, slope: -0.46, share: 0.30 },
        { x: 1.24, z: -1.25, w: 0.29, h: 2.48, tilt: 0.15, crackY: 0.28, slope: 0.40, share: 0.20 },
      ];

      for (const m of monolithSpecs) {
        const innerSign = m.x < 0 ? 1 : -1;
        const depthAtten = smoothstep(-2.3, -0.1, m.z);
        const count = Math.round(cfg.monolithTotal * m.share);
        const cascCount = Math.round(cfg.monolithCascade * m.share);

        for (let i = 0; i < count; i++) {
          const rFace = rand();
          const tY = rand();
          const y0 = mix(-1.05, -1.05 + m.h, tY);
          const taper = mix(1.0, 0.56, tY);
          const hw = m.w * taper;

          let lx = 0, lz = 0, nx = 0, nz = 0;
          let isBevelEdge = false;
          if (rFace < 0.25) {
            lx = innerSign * hw + (rand() - 0.5) * 0.024;
            lz = hw + (rand() - 0.5) * 0.024;
            nx = innerSign * 0.72; nz = 0.70;
            isBevelEdge = true;
          } else if (rFace < 0.62) {
            const u = rand() * 2 - 1;
            lx = u * hw; lz = hw;
            nx = innerSign * 0.20; nz = 0.98;
          } else {
            lx = innerSign * hw;
            lz = (rand() * 2 - 1) * hw;
            nx = innerSign; nz = 0.12;
          }

          const strata = Math.abs(Math.sin(y0 * 14.0));
          if (strata < 0.08 && !isBevelEdge) continue;

          const jag = Math.sin(lx * 24.0 + lz * 18.0) * 0.022;
          const faultY = m.crackY + lx * m.slope + jag;
          const distFault = y0 - faultY;
          if (Math.abs(distFault) < 0.042) continue;

          let wx = m.x + lx;
          let wy = y0;
          let wz = m.z + lz;
          const isUpper = distFault > 0;
          if (isUpper) {
            wx += m.tilt * 0.20 + distFault * m.tilt * 0.55;
            wy += 0.05;
          }

          const faceGrad = smoothstep(-hw, hw, lx * innerSign);
          const key = isBevelEdge
            ? 1.15
            : Math.max(0.10, (nx * innerSign * 0.65 + nz * 0.55) * mix(0.32, 1.05, faceGrad));
          const nearFault = smoothstep(0.15, 0.042, Math.abs(distFault));
          const emberWeight = (nearFault > 0.16 && rand() < 0.85) ? smoothstep(0.16, 0.92, nearFault) : 0.0;
          const lum = clamp(key * mix(0.55, 1.08, depthAtten), 0.10, 1.12);

          // Pack: nx=m.tilt (for gentle upper drift), ny=isUpper?1:0, nz=depthAtten, m0=lum, m1=emberWeight
          pushPoint(wx, wy, wz, m.tilt, isUpper ? 1.0 : 0.0, depthAtten, lum, emberWeight, rand(), 4.0);
        }

        // Role 5: Continuous debris & ember waterfall shedding from each monolith's diagonal shear fault
        for (let c = 0; c < cascCount; c++) {
          const u = rand() * 2 - 1;
          const tY = clamp((m.crackY + 1.05) / m.h, 0.15, 0.85);
          const hw = m.w * mix(1.0, 0.56, tY);
          const lx = u * hw;
          const lz = (rand() * 2 - 1) * hw;
          const faultY = m.crackY + lx * m.slope + (rand() - 0.5) * 0.14;
          const wx = m.x + lx + (rand() < 0.5 ? m.tilt * 0.16 : 0);
          const wz = m.z + lz;
          pushPoint(wx, faultY, wz, innerSign, m.tilt, depthAtten, mix(0.60, 1.0, depthAtten), rand(), rand(), 5.0);
        }
      }

      // Role 6: Sweeping Anatomical Clavicles & 4-Pair Skeletal Ribcage Arches
      const perSideClav = Math.round(cfg.ribTotal * 0.22);
      const perSideRib = Math.round((cfg.ribTotal * 0.28) / 4);
      for (const side of [-1, 1]) {
        for (let s = 0; s < perSideClav; s++) {
          const t = rand();
          const x = side * mix(0.24, 1.56, t);
          const y = -0.60 - Math.sin(t * Math.PI * 0.85) * 0.09 - t * 0.18 + (rand() - 0.5) * 0.042;
          const z = mix(0.12, -0.40, t) + Math.sin(t * Math.PI) * 0.22 + (rand() - 0.5) * 0.042;
          const lum = smoothstep(1.0, 0.04, t) * 0.78 + 0.18;
          const ember = t > 0.62 && rand() < 0.30 ? 0.90 : 0.0;
          pushPoint(x, y, z, side, 0.0, 1.0, lum, ember, rand(), 6.0);
        }
        for (let rib = 0; rib < 4; rib++) {
          const yBase = -0.72 - rib * 0.115;
          const rx = 0.95 + rib * 0.18;
          const rz = 0.54 + rib * 0.06;
          for (let s = 0; s < perSideRib; s++) {
            const t = rand();
            const ang = mix(0.28, 2.22, t);
            const x = side * Math.sin(ang) * rx + (rand() - 0.5) * 0.036;
            const y = yBase - Math.sin(ang * 0.65) * 0.10 + (rand() - 0.5) * 0.032;
            const z = Math.cos(ang) * rz - 0.26 + (rand() - 0.5) * 0.036;
            const lum = smoothstep(0.12, 0.92, Math.sin(ang)) * smoothstep(4.0, 0.0, rib) * 0.80;
            const ember = t > 0.70 && rand() < 0.28 ? 0.88 : 0.0;
            pushPoint(x, y, z, side, rib * 0.25, 1.0, lum, ember, rand(), 6.0);
          }
        }
      }

      // Role 7: Gathered Floor Ash Drifts & Smoldering Embers
      for (let i = 0; i < cfg.floorTotal; i++) {
        const fx = (rand() * 2 - 1) * 2.95;
        const fz = mix(-2.85, 1.12, Math.pow(rand(), 0.85));
        const mound = 0.09 * Math.exp(-(fx * fx) * 1.2) + 0.10 * Math.exp(-Math.pow(Math.abs(fx) - 1.65, 2) * 2.4);
        const fy = -1.03 + mound * rand();
        const isEmber = rand() < 0.18 ? 1.0 : 0.0;
        const depthFade = smoothstep(-2.95, 0.72, fz);
        pushPoint(fx, fy, fz, 0.0, 1.0, 0.0, depthFade, isEmber, rand(), 7.0);
      }

      // Role 8: Close Foreground Out-of-Focus Bokeh Ash & Crimson Embers (strong parallax!)
      for (let i = 0; i < cfg.bokehTotal; i++) {
        let bx = (rand() * 2 - 1) * 1.45;
        if (Math.abs(bx) < 0.42 && rand() < 0.76) {
          bx = (rand() < 0.5 ? -1 : 1) * (0.55 + rand() * 0.95);
        }
        const by = (rand() * 2 - 1) * 1.15;
        const bz = mix(1.05, 1.72, rand());
        const isEmber = rand() < 0.38 ? 1.0 : 0.0;
        const radScale = 0.45 + rand() * 0.85;
        pushPoint(bx, by, bz, radScale, 0.0, 1.0, 0.24 + rand() * 0.28, isEmber, rand(), 8.0);
      }

      resolve({ data: data.subarray(0, written * 10), count: written });
    }

    requestAnimationFrame(step);
  });
}

/**
 * Builds the single unified gl.LINES buffer (8 floats per vertex):
 *   (aPos.xyz, aAux.xyz, aAlpha, aType)
 *   aType 0 = Shattered elliptic-curve orbital vault rings (aAux = ringIndex, crackTip, angleSpeed)
 *   aType 1 = Receding fractured perspective floor grid (aAux = chasmGlow, 0, 0)
 *   aType 2 = Multi-depth vertical collapse rain (aPos = x, ySeed, z; aAux = len, speed, isTail)
 */
function buildArchitectureLines(rainCount) {
  let seed = 9001204;
  const rand = () => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 4294967296;
  };

  const verts = [];
  function pushSeg(x0, y0, z0, x1, y1, z1, ax, ay, az, a0, a1, type, isTail1 = ay) {
    verts.push(x0, y0, z0, ax, ay, az, a0, type);
    verts.push(x1, y1, z1, ax, isTail1, az, a1, type);
  }

  // 2A. Shattered Concentric Elliptic-Curve Rings in Deep Distance
  for (let ring = 0; ring < 3; ring++) {
    const rX = 1.60 + ring * 0.62;
    const rY = 1.18 + ring * 0.44;
    const z = -1.45 - ring * 0.55;
    const tilt = (ring - 1) * 0.26;
    const ct = Math.cos(tilt), st = Math.sin(tilt);
    const speed = (ring % 2 === 0 ? 1 : -1) * (0.032 - ring * 0.006);
    const segs = 120;
    for (let s = 0; s < segs; s++) {
      const gap = Math.sin(s * 0.52 + ring * 2.15) + Math.cos(s * 0.19 - ring) * 0.35;
      if (gap < -0.28) continue;
      const a0 = (s / segs) * Math.PI * 2;
      const a1 = ((s + 0.88) / segs) * Math.PI * 2;
      const drop = Math.max(0, -Math.sin(a0)) * 0.24 * (ring + 1) * (gap > 0.55 ? 1.35 : 0.35);
      const x0 = Math.cos(a0) * rX, y0 = Math.sin(a0) * rY - drop;
      const x1 = Math.cos(a1) * rX, y1 = Math.sin(a1) * rY - drop;
      const rx0 = x0 * ct - y0 * st, ry0 = x0 * st + y0 * ct + 0.18;
      const rx1 = x1 * ct - y1 * st, ry1 = x1 * st + y1 * ct + 0.18;
      const isCrackTip = gap < -0.02 ? 1.0 : 0.0;
      const fade = (0.34 - ring * 0.065) * (isCrackTip > 0.5 ? 1.75 : 1.0);
      pushSeg(rx0, ry0, z, rx1, ry1, z, ring, isCrackTip, speed, fade, fade * 0.85, 0.0, isCrackTip);

      if (s % 4 === 0) {
        const tx = Math.cos(a0) * (rX + 0.085), ty = Math.sin(a0) * (rY + 0.085) - drop;
        const rtx = tx * ct - ty * st, rty = tx * st + ty * ct + 0.18;
        pushSeg(rx0, ry0, z, rtx, rty, z, ring, 0.0, speed, fade * 0.9, 0.0, 0.0, 0.0);
      }
    }
  }

  // 2B. Receding Fractured Perspective Ossuary Floor Lattice
  for (let gz = 0; gz < 18; gz++) {
    const z = 0.94 - gz * 0.28;
    const fade = smoothstep(-4.1, 0.72, z) * 0.26;
    for (let gx = -14; gx < 14; gx++) {
      const xA = gx * 0.34, xB = (gx + 1) * 0.34;
      const sagA = -0.16 * Math.exp(-(xA * xA) * 0.62) * smoothstep(-3.0, 0.4, z);
      const sagB = -0.16 * Math.exp(-(xB * xB) * 0.62) * smoothstep(-3.0, 0.4, z);
      const chasmA = Math.exp(-(xA * xA) * 1.1) * smoothstep(-2.4, 0.5, z);
      const yA = -1.03 + sagA;
      const yB = -1.03 + sagB;
      pushSeg(xA, yA, z, xB, yB, z, chasmA, 0.0, 0.0, fade, fade, 1.0, 0.0);
      pushSeg(xA, yA, z, xA, yA, z - 0.28, chasmA, 0.0, 0.0, fade, fade * 0.72, 1.0, 0.0);
    }
  }

  // 2C. Full-Width Multi-Depth Vertical Collapse Rain
  for (let i = 0; i < rainCount; i++) {
    const x = rand() * 2.4 - 1.2;
    const ySeed = rand();
    const depth = rand(); // 0 = far, 1 = close
    const len = 0.09 + rand() * 0.28;
    const speed = 0.16 + rand() * 0.38;
    const isEmber = depth > 0.85 ? 1.0 : 0.0;
    // aPos = (x, ySeed, depth), aAux = (len, isTail, speed), aAlpha = isEmber, aType = 2.0
    verts.push(x, ySeed, depth, len, 0.0, speed, isEmber, 2.0);
    verts.push(x, ySeed, depth, len, 1.0, speed, isEmber, 2.0);
  }

  return { data: new Float32Array(verts), vertexCount: verts.length / 8 };
}

// --- PASS 1: Fullscreen Volumetric Cathedral Atmosphere ---
const ATMOS_VS = `#version 300 es
precision highp float;
out vec2 vUv;
void main() {
  vec2 pos = vec2((gl_VertexID == 1) ? 3.0 : -1.0, (gl_VertexID == 2) ? 3.0 : -1.0);
  vUv = pos * 0.5 + 0.5;
  gl_Position = vec4(pos, 0.999, 1.0);
}
`;

const ATMOS_FS = `#version 300 es
precision highp float;
in vec2 vUv;
uniform float uTime;
uniform vec2 uResolution;
uniform vec2 uCamShift;
uniform float uIntensity;
uniform float uPulse;
uniform vec3 uPulseColor;
uniform vec2 uPulseOrigin;
out vec4 fragColor;

void main() {
  float aspect = uResolution.x / max(uResolution.y, 1.0);
  vec2 ndc = vUv * 2.0 - 1.0;
  float ux = ndc.x * aspect - uCamShift.x * 0.75;
  float v = ndc.y - uCamShift.y * 0.45;

  vec3 col = vec3(0.0078, 0.0078, 0.0118); // #020203 pure obsidian void

  // Glacial diagonal volumetric light shafts descending across the vault
  float drift = uTime * 0.055;
  float rayA = sin((ux * 1.9 + v * 0.85) * 2.6 + 0.5 + drift) * 0.5 + 0.5;
  float rayB = sin((ux * 1.3 - v * 0.72) * 3.4 - 1.1 - drift * 0.75) * 0.5 + 0.5;
  float rayC = sin((ux * 3.1 + v * 1.15) * 2.0 + 2.4 + drift * 0.5) * 0.5 + 0.5;
  float rayB2 = rayB * rayB;
  float topFalloff = smoothstep(-0.62, 1.0, v);
  float shafts = (pow(max(rayA, 1e-4), 3.2) * 0.088 + (rayB2 * rayB2) * 0.064 + pow(max(rayC, 1e-4), 5.5) * 0.044) * topFalloff;
  col += vec3(0.96, 0.93, 0.89) * shafts * uIntensity;

  // Crimson ember chasm glow rising slowly from below the fractured floor
  float floorPulse = 0.90 + 0.10 * sin(uTime * 0.42);
  float floorGlow = smoothstep(-0.18, -0.98, v) * smoothstep(2.25, 0.0, abs(ux)) * floorPulse;
  col += vec3(0.16, 0.026, 0.022) * floorGlow * uIntensity;

  // Core vault depth haze separating skull & flanking monoliths from deep black
  float dy = v - 0.12;
  float coreHaze = exp(-((ux * ux) * 0.52 + (dy * dy) * 1.35)) * 0.068;
  col += vec3(0.96, 0.91, 0.89) * coreHaze * uIntensity;

  // Single decaying semantic verdict or touch-tap ripple wave
  if (uPulse > 0.002) {
    vec2 pDelta = vec2((ux - uPulseOrigin.x * aspect) * 0.78, v - uPulseOrigin.y);
    float waveR = length(pDelta);
    float rw = (waveR - (1.0 - uPulse) * 1.65) * 3.8;
    float ring = exp(-(rw * rw));
    col += uPulseColor * (ring * 0.16 + coreHaze * 1.2) * uPulse * uIntensity;
  }

  fragColor = vec4(col, 1.0);
}
`;

// --- PASS 2: Shattered Elliptic Rings + Fractured Floor Lattice + Collapse Rain ---
const LINES_VS = `#version 300 es
precision highp float;

layout(location = 0) in vec3 aPos;
layout(location = 1) in vec3 aAux;
layout(location = 2) in float aAlpha;
layout(location = 3) in float aType;

uniform float uTime;
uniform vec2 uResolution;
uniform vec2 uWorldRot;
uniform vec2 uCamShift;
uniform vec2 uOffset;
uniform float uScale;
uniform vec2 uPointer;
uniform float uPointerActive;
uniform float uIntensity;

out vec3 vColor;
out float vAlpha;

void main() {
  float aspect = uResolution.x / max(uResolution.y, 1.0);

  if (aType > 1.5) {
    // Type 2: Full-width multi-depth collapse rain
    float depth = aPos.z;
    float len = aAux.x;
    float isTail = aAux.y;
    float speed = aAux.z;
    float prog = fract(aPos.y + uTime * speed * mix(0.65, 1.15, uIntensity));
    float yHead = 1.34 - prog * 2.68;
    float y = yHead + isTail * len;
    // Depth-based parallax across the entire black viewport
    float x = aPos.x - uCamShift.x * mix(0.18, 0.95, depth) / max(aspect, 0.7);
    y -= uCamShift.y * mix(0.12, 0.65, depth);

    vec2 d = vec2((x - uPointer.x) * aspect, y - uPointer.y);
    float dist = length(d);
    float push = uPointerActive * smoothstep(0.38, 0.0, dist);
    x += sign(d.x + 0.0001) * push * 0.062 / aspect;

    gl_Position = vec4(x, y, 0.96, 1.0);
    float isEmber = aAlpha;
    vColor = mix(vec3(0.96, 0.94, 0.90), vec3(1.0, 0.24, 0.19), isEmber);
    float headAlpha = mix(0.045, 0.19, depth) * (1.0 - isTail) * uIntensity;
    vAlpha = headAlpha * smoothstep(1.22, 0.85, abs(y));
    return;
  }

  vec3 pos = aPos;
  vec3 col = vec3(0.94, 0.90, 0.86);
  float alpha = aAlpha * uIntensity;

  if (aType < 0.5) {
    // Type 0: Shattered elliptic-curve orbital vault rings
    float ang = uTime * aAux.z;
    float ca = cos(ang), sa = sin(ang);
    vec2 centered = pos.xy - vec2(0.0, 0.18);
    pos.x = centered.x * ca - centered.y * sa;
    pos.y = centered.x * sa + centered.y * ca + 0.18;

    float isCrackTip = aAux.y;
    float smolder = 0.78 + 0.22 * sin(uTime * 0.55 + aAux.x * 2.1);
    col = mix(vec3(0.93, 0.90, 0.86), vec3(1.0, 0.25, 0.19), isCrackTip * smolder);
  } else {
    // Type 1: Receding fractured perspective floor lattice
    float chasmGlow = aAux.x;
    float pulse = 0.72 + 0.28 * sin(uTime * 0.45 + pos.x * 1.4);
    col = mix(vec3(0.94, 0.90, 0.86), vec3(1.0, 0.26, 0.20), chasmGlow * 0.45 * pulse);
  }

  // Unified 3D world camera transform (entire environment reacts to pointer!)
  vec3 rel = pos - vec3(uCamShift.x, uCamShift.y, 0.0);
  float wy = cos(uWorldRot.x), wsy = sin(uWorldRot.x);
  float wp = cos(uWorldRot.y), wsp = sin(uWorldRot.y);
  vec3 r1 = vec3(rel.x * wy + rel.z * wsy, rel.y, -rel.x * wsy + rel.z * wy);
  vec3 r2 = vec3(r1.x, r1.y * wp - r1.z * wsp, r1.y * wsp + r1.z * wp);

  float camZ = 2.95;
  float dz = max(camZ - r2.z, 0.28);
  float invZ = 2.38 / dz;
  vec2 ndc = vec2(r2.x * invZ * uScale / aspect, r2.y * invZ * uScale) + uOffset;

  // Subtle wake deflection on floor/ring lines near pointer
  vec2 delta = ndc - uPointer;
  delta.x *= aspect;
  float pField = uPointerActive * smoothstep(0.32, 0.0, length(delta));
  ndc.y -= pField * 0.015;
  col = mix(col, vec3(1.0, 0.26, 0.20), pField * 0.55);

  float depthZ = clamp((1.6 - r2.z) / 5.5, -0.94, 0.94);
  gl_Position = vec4(ndc, depthZ, 1.0);
  vColor = col;
  vAlpha = alpha;
}
`;

const LINES_FS = `#version 300 es
precision highp float;
in vec3 vColor;
in float vAlpha;
out vec4 fragColor;
void main() {
  if (vAlpha < 0.008) discard;
  fragColor = vec4(vColor, vAlpha);
}
`;

// --- PASS 3: Unified 3D Particle World (Skull, Monoliths, Ribs, Ash Floor, Foreground Bokeh) ---
const WORLD_VS = `#version 300 es
precision highp float;

layout(location = 0) in vec3 aPos;
layout(location = 1) in vec3 aNormal;
layout(location = 2) in vec4 aMeta; // x=m0, y=m1, z=phase, w=role

uniform float uTime;
uniform float uDpr;
uniform vec2 uResolution;
uniform vec2 uWorldRot;
uniform vec2 uSkullRot;
uniform vec2 uCamShift;
uniform vec2 uOffset;
uniform float uScale;
uniform vec2 uPointer;
uniform vec2 uPointerVel;
uniform float uPointerActive;
uniform float uIntensity;

out vec3 vColor;
out float vAlpha;
out float vSoft;

void main() {
  float m0 = aMeta.x;
  float m1 = aMeta.y;
  float phase = aMeta.z;
  float role = aMeta.w;

  float aspect = uResolution.x / max(uResolution.y, 1.0);
  // Keep flanking monoliths visible along the edges on narrow portrait phones
  float wingSquash = mix(0.56, 1.0, smoothstep(0.45, 1.15, aspect));

  vec3 pos = aPos;
  vec3 nrm = aNormal;
  vec3 col = vec3(0.95, 0.93, 0.89);
  float alpha = 1.0;
  float sizePx = 3.0;
  float soft = 0.22;
  float wakeRadius = 0.34;
  float wakeStrength = 1.0;
  float camParallaxMul = 1.0;

  if (role < 3.5) {
    // --- ROLES 0..3: Central Anatomical 3D Skull, Waterfall, Shearing Jaw, Cranial Crack ---
    float ao = m0;
    float fallT = 0.0;
    float ember = 0.0;

    if (role > 0.5 && role < 1.5) {
      // Heavy accelerating waterfall striking the ash floor at y = -1.03
      float speed = 0.19 + fract(phase * 13.37) * 0.16;
      fallT = fract(uTime * speed + phase);
      float g = fallT * fallT;
      pos.y -= g * 2.25 + fallT * 0.24;
      float hitFloor = smoothstep(-0.98, -1.08, pos.y);
      pos.y = max(pos.y, -1.05 + (fract(phase * 31.1) - 0.5) * 0.04);
      pos.x += sin(fallT * 5.0 + phase * 41.0) * 0.045 * fallT + (fract(phase * 7.1) - 0.5) * (0.24 * fallT + hitFloor * 0.32);
      pos.z += (fract(phase * 19.7) - 0.5) * (0.18 * fallT + hitFloor * 0.26);
      ember = smoothstep(0.28, 0.0, fallT) * smoothstep(0.0, 0.04, fallT) * step(0.54, fract(phase * 29.3));
      soft = 0.40;
    } else if (role > 1.5 && role < 2.5) {
      // Right cheekbone & mandible actively shearing away
      float speed = 0.13 + fract(phase * 9.7) * 0.11;
      float cyc = fract(uTime * speed + phase);
      fallT = smoothstep(0.10, 1.0, cyc);
      pos.y -= fallT * fallT * 1.72;
      pos.x += (fract(phase * 5.3) - 0.40) * 0.20 * fallT;
      ember = smoothstep(0.32, 0.02, fallT) * smoothstep(0.01, 0.08, fallT) * step(0.46, fract(phase * 17.1));
    } else if (role > 2.5) {
      // Cranial fracture fissure — slow smolder (<= 0.55 Hz, strictly no flashing)
      float pulse = 0.72 + 0.28 * sin(uTime * 0.55 + phase * 18.0);
      ember = pulse * step(0.26, fract(phase * 11.7));
    }

    // Extra subtle skull gaze turn before world camera rotation
    float cy = cos(uSkullRot.x), sy = sin(uSkullRot.x);
    float cp = cos(uSkullRot.y), sp = sin(uSkullRot.y);
    vec3 p1 = vec3(pos.x * cy + pos.z * sy, pos.y, -pos.x * sy + pos.z * cy);
    pos = vec3(p1.x, p1.y * cp - p1.z * sp, p1.y * sp + p1.z * cp);
    pos.y += 0.06 + sin(uTime * 0.48) * 0.015;

    vec3 n1 = vec3(nrm.x * cy + nrm.z * sy, nrm.y, -nrm.x * sy + nrm.z * cy);
    vec3 n2 = vec3(n1.x, n1.y * cp - n1.z * sp, n1.y * sp + n1.z * cp);

    float keyLight = max(0.0, dot(n2, normalize(vec3(-0.36, 0.48, 0.80))));
    float rimLight = pow(max(1.0 - max(0.0, n2.z), 1e-4), 1.9) * max(0.0, n2.x * 0.86 + n2.y * 0.22 + 0.26);
    float fillLight = max(0.0, dot(n2, normalize(vec3(0.22, -0.30, 0.65)))) * 0.16;
    float aoCurve = pow(max(ao, 1e-4), 1.6);
    float lattice = 0.90 + 0.10 * cos(aPos.x * 48.0) * cos(aPos.y * 48.0);
    float lum = clamp((0.02 + pow(max(keyLight, 1e-4), 1.08) * 1.18 + rimLight * 0.74 + fillLight) * aoCurve * lattice, 0.01, 1.25);

    float frontVis = smoothstep(-0.26, 0.06, n2.z);
    col = mix(vec3(0.06, 0.06, 0.075), vec3(0.99, 0.97, 0.93), clamp(lum, 0.0, 1.0));
    col = mix(col, vec3(1.0, 0.23, 0.18), clamp(ember, 0.0, 1.0));

    float fallFade = (role > 0.5 && role < 2.5) ? pow(max(1.0 - fallT, 1e-4), 1.08) : 1.0;
    alpha = mix(0.64, 0.99, clamp(lum * 1.15 + ember, 0.0, 1.0)) * fallFade * frontVis;
    if (role > 0.5 && role < 1.5) alpha *= 0.90;
    sizePx = mix(2.3, 4.3, clamp(lum, 0.0, 1.0)) * mix(1.0, 0.66, fallT) + ember * 1.1;

  } else if (role < 4.5) {
    // --- ROLE 4: Four Sculpted Collapsing Stone-Lattice Monoliths ---
    float tilt = nrm.x;
    float isUpper = nrm.y;
    float depthAtten = nrm.z;
    float lum = m0;
    float emberWeight = m1;

    pos.x *= wingSquash;
    if (isUpper > 0.5) {
      // Severed upper monolith crown sways & creeps imperceptibly along its shear fault
      float drift = sin(uTime * 0.34 + phase * 6.28) * 0.018;
      pos.x += tilt * drift;
      pos.y += abs(drift) * 0.25;
    }

    float faultPulse = 0.72 + 0.28 * sin(uTime * 0.52 + phase * 14.0);
    float ember = emberWeight * faultPulse;
    col = mix(vec3(0.08, 0.08, 0.10), vec3(0.97, 0.95, 0.90), clamp(lum, 0.0, 1.0));
    col = mix(col, vec3(1.0, 0.22, 0.17), clamp(ember, 0.0, 1.0));
    alpha = mix(0.46, 0.96, depthAtten * clamp(lum + ember, 0.0, 1.0));
    sizePx = mix(1.9, 3.8, clamp(lum * depthAtten, 0.0, 1.0)) + ember * 0.9;
    wakeRadius = 0.38;

  } else if (role < 5.5) {
    // --- ROLE 5: Continuous Monolith Fault Shedding Cascades ---
    float depthAtten = nrm.z;
    float speed = 0.15 + fract(phase * 11.7) * 0.14;
    float fallT = fract(uTime * speed + phase);
    pos.x *= wingSquash;
    pos.y -= fallT * fallT * 1.75 + fallT * 0.18;
    pos.y = max(pos.y, -1.04);
    pos.x += (fract(phase * 7.3) - 0.5) * 0.30 * fallT + nrm.y * fallT * 0.12;
    pos.z += (fract(phase * 17.9) - 0.5) * 0.18 * fallT;

    float ember = smoothstep(0.32, 0.0, fallT) * step(0.42, m1);
    col = mix(vec3(0.93, 0.91, 0.86), vec3(1.0, 0.23, 0.18), ember);
    alpha = pow(max(1.0 - fallT, 1e-4), 1.15) * depthAtten * 0.78;
    sizePx = mix(2.7, 1.4, fallT) + ember * 0.6;
    soft = 0.42;

  } else if (role < 6.5) {
    // --- ROLE 6: Sweeping Anatomical Clavicles & 4-Pair Skeletal Ribcage Arches ---
    float lum = m0;
    float ember = m1 * (0.76 + 0.24 * sin(uTime * 0.48 + phase * 10.0));
    pos.x *= mix(0.76, 1.0, smoothstep(0.45, 1.15, aspect));
    pos.y += sin(uTime * 0.42 + pos.x * 1.4) * 0.008;
    col = mix(vec3(0.10, 0.10, 0.12), vec3(0.95, 0.93, 0.89), clamp(lum, 0.0, 1.0));
    col = mix(col, vec3(1.0, 0.23, 0.18), clamp(ember, 0.0, 1.0));
    alpha = clamp(lum * 0.88 + ember * 0.2, 0.12, 0.92);
    sizePx = mix(1.9, 3.5, clamp(lum, 0.0, 1.0));

  } else if (role < 7.5) {
    // --- ROLE 7: Gathered Floor Ash Drifts & Smoldering Embers ---
    float depthFade = m0;
    float isEmber = m1;
    float smolder = isEmber * (0.68 + 0.32 * sin(uTime * 0.50 + phase * 22.0));
    col = mix(vec3(0.93, 0.91, 0.87), vec3(1.0, 0.25, 0.19), smolder);
    alpha = depthFade * mix(0.64, 0.88, smolder);
    sizePx = mix(1.7, 3.8, depthFade) + smolder * 0.5;
    wakeRadius = 0.42;
    wakeStrength = 0.75;

  } else {
    // --- ROLE 8: Close Foreground Out-of-Focus Bokeh Ash & Crimson Embers ---
    float radScale = nrm.x;
    float isEmber = m1;
    float driftProg = fract(phase + uTime * (0.045 + fract(phase * 13.1) * 0.045));
    pos.y = 1.25 - driftProg * 2.50;
    pos.x += sin(uTime * 0.32 + phase * 19.0) * 0.06;
    pos.x *= wingSquash;

    col = mix(vec3(0.95, 0.93, 0.89), vec3(1.0, 0.25, 0.19), isEmber);
    alpha = m0 * smoothstep(1.22, 0.82, abs(pos.y));
    sizePx = (6.0 + radScale * 10.5);
    soft = 0.04;
    camParallaxMul = 2.35;
    wakeRadius = 0.48;
    wakeStrength = 1.35;
  }

  // Unified 3D camera parallax & rotation across the entire collapsing environment
  vec3 rel = pos - vec3(uCamShift.x * camParallaxMul, uCamShift.y * camParallaxMul, 0.0);
  float wy = cos(uWorldRot.x), wsy = sin(uWorldRot.x);
  float wp = cos(uWorldRot.y), wsp = sin(uWorldRot.y);
  vec3 r1 = vec3(rel.x * wy + rel.z * wsy, rel.y, -rel.x * wsy + rel.z * wy);
  vec3 r2 = vec3(r1.x, r1.y * wp - r1.z * wsp, r1.y * wsp + r1.z * wp);

  float camZ = 2.95;
  float dz = max(camZ - r2.z, 0.30);
  float invZ = 2.38 / dz;
  vec2 ndc = vec2(r2.x * invZ * uScale / aspect, r2.y * invZ * uScale) + uOffset;

  // Whole-environment pointer gravitational shear & fracture ember wake
  vec2 delta = ndc - uPointer;
  delta.x *= aspect;
  float dist = length(delta);
  float field = uPointerActive * smoothstep(wakeRadius, 0.0, dist) * wakeStrength;
  if (field > 0.001) {
    vec2 dir = dist > 0.001 ? normalize(delta) : vec2(0.0, -1.0);
    float velMag = clamp(length(uPointerVel) * 20.0, 0.0, 1.6);
    float jitter = (fract(phase * 37.3) - 0.5) * 0.5 + 0.78;
    vec2 push = dir * field * (0.062 + velMag * 0.072) * jitter;
    push.y -= field * field * (0.12 + velMag * 0.10) * jitter;
    push += uPointerVel * field * 0.62;
    ndc.x += push.x / aspect;
    ndc.y += push.y;
    col = mix(col, vec3(1.0, 0.24, 0.18), clamp(field * (0.85 + velMag * 0.3), 0.0, 1.0));
    sizePx += field * 1.0;
  }

  float depthZ = clamp((1.9 - r2.z) / 5.6, -0.96, 0.96);
  // Keep close foreground bokeh safely in front of geometry without clipping depth
  if (role > 7.5) depthZ = -0.92;

  gl_Position = vec4(ndc, depthZ, 1.0);
  float maxPt = role > 7.5 ? 24.0 : 10.5;
  gl_PointSize = clamp(sizePx * uDpr * clamp(uScale, 0.68, 1.25), 1.5, maxPt);

  vColor = col;
  vAlpha = alpha * uIntensity;
  vSoft = soft;
}
`;

const WORLD_FS = `#version 300 es
precision highp float;
in vec3 vColor;
in float vAlpha;
in float vSoft;
out vec4 fragColor;

void main() {
  if (vAlpha < 0.015) discard;
  vec2 c = gl_PointCoord - 0.5;
  float r = length(c) * 2.0;
  if (r > 1.0) discard;
  float a = smoothstep(1.0, vSoft, r) * vAlpha;
  fragColor = vec4(vColor, a);
}
`;

function compileProgram(gl, vsSrc, fsSrc) {
  const vs = gl.createShader(gl.VERTEX_SHADER);
  gl.shaderSource(vs, vsSrc);
  gl.compileShader(vs);
  if (!gl.getShaderParameter(vs, gl.COMPILE_STATUS)) {
    throw new Error(gl.getShaderInfoLog(vs) || 'VS compile error');
  }
  const fs = gl.createShader(gl.FRAGMENT_SHADER);
  gl.shaderSource(fs, fsSrc);
  gl.compileShader(fs);
  if (!gl.getShaderParameter(fs, gl.COMPILE_STATUS)) {
    throw new Error(gl.getShaderInfoLog(fs) || 'FS compile error');
  }
  const prog = gl.createProgram();
  gl.attachShader(prog, vs);
  gl.attachShader(prog, fs);
  gl.linkProgram(prog);
  if (!gl.getProgramParameter(prog, gl.LINK_STATUS)) {
    throw new Error(gl.getProgramInfoLog(prog) || 'Program link error');
  }
  gl.deleteShader(vs);
  gl.deleteShader(fs);
  return prog;
}

export async function mountOssuary(canvas, options = {}) {
  const mode = options.mode === 'receded' ? 'receded' : 'hero';
  const onReady = typeof options.onReady === 'function' ? options.onReady : () => {};
  const onFallback = typeof options.onFallback === 'function' ? options.onFallback : () => {};

  const gl = canvas.getContext('webgl2', {
    alpha: false,
    antialias: false,
    depth: true,
    powerPreference: 'default',
  });

  if (!gl) {
    onFallback();
    return null;
  }

  let atmosProg, linesProg, worldProg;
  try {
    atmosProg = compileProgram(gl, ATMOS_VS, ATMOS_FS);
    linesProg = compileProgram(gl, LINES_VS, LINES_FS);
    worldProg = compileProgram(gl, WORLD_VS, WORLD_FS);
  } catch {
    onFallback();
    return null;
  }

  const isCompact = window.innerWidth < 760;
  const worldCfg = mode === 'receded'
    ? {
        skullSurface: 7000,
        skullCascade: 1800,
        monolithTotal: 3400,
        monolithCascade: 900,
        ribTotal: 1500,
        floorTotal: 1400,
        bokehTotal: 80,
        rainCount: 160,
      }
    : isCompact
      ? {
          skullSurface: 10500,
          skullCascade: 3200,
          monolithTotal: 4600,
          monolithCascade: 1200,
          ribTotal: 2200,
          floorTotal: 1800,
          bokehTotal: 110,
          rainCount: 280,
        }
      : {
          skullSurface: 14500,
          skullCascade: 4800,
          monolithTotal: 7800,
          monolithCascade: 1800,
          ribTotal: 3400,
          floorTotal: 2800,
          bokehTotal: 165,
          rainCount: 440,
        };

  const { data: worldData, count: worldCount } = await generateWorldAsync(worldCfg);
  const lines = buildArchitectureLines(worldCfg.rainCount);

  // Pass 1 VAO (empty fullscreen triangle)
  const atmosVao = gl.createVertexArray();

  // Pass 2 VAO (unified lines)
  const linesVao = gl.createVertexArray();
  gl.bindVertexArray(linesVao);
  const linesBuf = gl.createBuffer();
  gl.bindBuffer(gl.ARRAY_BUFFER, linesBuf);
  gl.bufferData(gl.ARRAY_BUFFER, lines.data, gl.STATIC_DRAW);
  const lStride = 8 * 4;
  gl.enableVertexAttribArray(0);
  gl.vertexAttribPointer(0, 3, gl.FLOAT, false, lStride, 0);
  gl.enableVertexAttribArray(1);
  gl.vertexAttribPointer(1, 3, gl.FLOAT, false, lStride, 12);
  gl.enableVertexAttribArray(2);
  gl.vertexAttribPointer(2, 1, gl.FLOAT, false, lStride, 24);
  gl.enableVertexAttribArray(3);
  gl.vertexAttribPointer(3, 1, gl.FLOAT, false, lStride, 28);

  // Pass 3 VAO (unified 3D particle world)
  const worldVao = gl.createVertexArray();
  gl.bindVertexArray(worldVao);
  const worldBuf = gl.createBuffer();
  gl.bindBuffer(gl.ARRAY_BUFFER, worldBuf);
  gl.bufferData(gl.ARRAY_BUFFER, worldData, gl.STATIC_DRAW);
  const wStride = 10 * 4;
  gl.enableVertexAttribArray(0);
  gl.vertexAttribPointer(0, 3, gl.FLOAT, false, wStride, 0);
  gl.enableVertexAttribArray(1);
  gl.vertexAttribPointer(1, 3, gl.FLOAT, false, wStride, 12);
  gl.enableVertexAttribArray(2);
  gl.vertexAttribPointer(2, 4, gl.FLOAT, false, wStride, 24);
  gl.bindVertexArray(null);

  const aLoc = {
    uTime: gl.getUniformLocation(atmosProg, 'uTime'),
    uResolution: gl.getUniformLocation(atmosProg, 'uResolution'),
    uCamShift: gl.getUniformLocation(atmosProg, 'uCamShift'),
    uIntensity: gl.getUniformLocation(atmosProg, 'uIntensity'),
    uPulse: gl.getUniformLocation(atmosProg, 'uPulse'),
    uPulseColor: gl.getUniformLocation(atmosProg, 'uPulseColor'),
    uPulseOrigin: gl.getUniformLocation(atmosProg, 'uPulseOrigin'),
  };
  const lLoc = {
    uTime: gl.getUniformLocation(linesProg, 'uTime'),
    uResolution: gl.getUniformLocation(linesProg, 'uResolution'),
    uWorldRot: gl.getUniformLocation(linesProg, 'uWorldRot'),
    uCamShift: gl.getUniformLocation(linesProg, 'uCamShift'),
    uOffset: gl.getUniformLocation(linesProg, 'uOffset'),
    uScale: gl.getUniformLocation(linesProg, 'uScale'),
    uPointer: gl.getUniformLocation(linesProg, 'uPointer'),
    uPointerActive: gl.getUniformLocation(linesProg, 'uPointerActive'),
    uIntensity: gl.getUniformLocation(linesProg, 'uIntensity'),
  };
  const wLoc = {
    uTime: gl.getUniformLocation(worldProg, 'uTime'),
    uDpr: gl.getUniformLocation(worldProg, 'uDpr'),
    uResolution: gl.getUniformLocation(worldProg, 'uResolution'),
    uWorldRot: gl.getUniformLocation(worldProg, 'uWorldRot'),
    uSkullRot: gl.getUniformLocation(worldProg, 'uSkullRot'),
    uCamShift: gl.getUniformLocation(worldProg, 'uCamShift'),
    uOffset: gl.getUniformLocation(worldProg, 'uOffset'),
    uScale: gl.getUniformLocation(worldProg, 'uScale'),
    uPointer: gl.getUniformLocation(worldProg, 'uPointer'),
    uPointerVel: gl.getUniformLocation(worldProg, 'uPointerVel'),
    uPointerActive: gl.getUniformLocation(worldProg, 'uPointerActive'),
    uIntensity: gl.getUniformLocation(worldProg, 'uIntensity'),
  };

  let width = 1, height = 1, dpr = 1;
  function resize() {
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    const rect = canvas.getBoundingClientRect();
    width = Math.max(1, Math.round(rect.width * dpr));
    height = Math.max(1, Math.round(rect.height * dpr));
    if (canvas.width !== width || canvas.height !== height) {
      canvas.width = width;
      canvas.height = height;
    }
    gl.viewport(0, 0, width, height);
  }
  resize();

  let targetPtrX = 0.0, targetPtrY = 0.0;
  let ptrX = 0.0, ptrY = 0.0;
  let prevPtrX = 0.0, prevPtrY = 0.0;
  let ptrVelX = 0.0, ptrVelY = 0.0;
  let ptrActive = 0.0;
  let targetActive = 0.0;
  let touchWake = 0.0;

  let camShiftX = 0.0, camShiftY = 0.0;
  let worldYaw = 0.0, worldPitch = 0.0;
  let skullYaw = -0.10, skullPitch = 0.05;

  let smoothHeroScroll = 0.0;
  let smoothDocScroll = 0.0;
  let scrollVel = 0.0;
  let lastScrollY = window.scrollY || 0;

  let simTime = 0.0;
  let lastFrameTs = 0.0;
  let rafId = 0;
  let userPaused = Boolean(options.startPaused);
  let visibleInViewport = true;
  let tabHidden = document.hidden;
  let contextLost = false;
  let scanBoost = 0.0;
  let targetScanBoost = 0.0;
  let pulseEnergy = 0.0;
  let pulseColor = [0.96, 0.93, 0.89];
  let pulseOrigin = [0.0, 0.08];

  const coarseQuery = window.matchMedia?.('(pointer: coarse)');

  function eventToNdc(e) {
    const rect = canvas.getBoundingClientRect();
    return [
      ((e.clientX - rect.left) / Math.max(rect.width, 1)) * 2 - 1,
      -(((e.clientY - rect.top) / Math.max(rect.height, 1)) * 2 - 1),
    ];
  }

  function onPointerDown(e) {
    if (e.pointerType === 'mouse') return;
    const [nx, ny] = eventToNdc(e);
    targetPtrX = ptrX = prevPtrX = nx;
    targetPtrY = ptrY = prevPtrY = ny;
    touchWake = 1.0;
    if (pulseEnergy < 0.48) {
      pulseColor = [1.0, 0.30, 0.22];
      pulseOrigin = [nx, ny];
      pulseEnergy = 0.54;
    }
  }

  function onPointerMove(e) {
    const [nx, ny] = eventToNdc(e);
    targetPtrX = nx;
    targetPtrY = ny;
    if (e.pointerType === 'mouse') {
      targetActive = 1.0;
    } else {
      touchWake = Math.max(touchWake, 0.88);
    }
  }

  function onPointerLeave() {
    targetActive = 0.0;
  }

  function onPageShow() {
    resize();
    syncLoop();
  }

  window.addEventListener('pointerdown', onPointerDown, { passive: true });
  window.addEventListener('pointermove', onPointerMove, { passive: true });
  document.addEventListener('pointerleave', onPointerLeave, { passive: true });
  window.addEventListener('resize', resize, { passive: true });
  window.addEventListener('pageshow', onPageShow, { passive: true });
  window.visualViewport?.addEventListener('resize', resize, { passive: true });

  canvas.addEventListener('webglcontextlost', (e) => {
    e.preventDefault();
    contextLost = true;
    stopLoop();
    onFallback();
  });

  const observer = new IntersectionObserver((entries) => {
    visibleInViewport = entries.some((en) => en.isIntersecting);
    syncLoop();
  }, { threshold: 0.01 });
  observer.observe(canvas);

  function onVisibility() {
    tabHidden = document.hidden;
    syncLoop();
  }
  document.addEventListener('visibilitychange', onVisibility);

  function renderFrame(dt) {
    if (contextLost) return;
    scanBoost += (targetScanBoost - scanBoost) * (1 - Math.exp(-dt * 4.0));
    pulseEnergy *= Math.exp(-dt * 3.4);
    if (pulseEnergy < 0.002) pulseEnergy = 0.0;
    touchWake *= Math.exp(-dt * 1.35);
    if (touchWake < 0.004) touchWake = 0.0;

    const baseRate = mode === 'receded' ? 0.55 : 1.0;
    simTime += dt * baseRate * (1.0 + scanBoost * 0.55 + pulseEnergy * 0.35);

    const smooth = 1 - Math.exp(-dt * 8.5);
    ptrX += (targetPtrX - ptrX) * smooth;
    ptrY += (targetPtrY - ptrY) * smooth;
    ptrVelX = (ptrX - prevPtrX) * 0.55 + ptrVelX * 0.45;
    ptrVelY = (ptrY - prevPtrY) * 0.55 + ptrVelY * 0.45;
    prevPtrX = ptrX;
    prevPtrY = ptrY;
    ptrActive += (targetActive - ptrActive) * (1 - Math.exp(-dt * 4.5));
    const effectiveActive = Math.max(ptrActive, touchWake);

    const cssW = width / dpr;
    const cssH = Math.max(height / dpr, 1);
    const isCoarse = Boolean(coarseQuery?.matches) || cssW < 760;

    const curScrollY = window.scrollY || 0;
    const maxDocScroll = Math.max(document.documentElement.scrollHeight - cssH, 1);
    const rawDocScroll = clamp(curScrollY / maxDocScroll, 0, 1);
    const rawHeroScroll = clamp(curScrollY / Math.max(cssH * 0.75, 1), 0, 1);
    const scrollSmooth = 1 - Math.exp(-dt * 7.5);
    smoothHeroScroll += (rawHeroScroll - smoothHeroScroll) * scrollSmooth;
    smoothDocScroll += (rawDocScroll - smoothDocScroll) * scrollSmooth;
    const instVel = clamp((curScrollY - lastScrollY) / cssH, -0.35, 0.35);
    lastScrollY = curScrollY;
    scrollVel = scrollVel * Math.exp(-dt * 6.5) + instVel * 0.38;

    let offX = 0.0, offY = 0.07, scale = 1.04, intensity = 1.0;
    if (mode === 'receded') {
      offX = cssW < 760 ? 0.0 : 0.34;
      offY = 0.04 + (smoothDocScroll - 0.5) * 0.08;
      scale = cssW < 760 ? 0.68 : 0.88;
      intensity = cssW < 760 ? 0.17 : 0.24;
    } else {
      if (cssW < 640) {
        offX = 0.0;
        offY = mix(0.16, 0.05, smoothHeroScroll) + (smoothDocScroll - 0.5) * 0.04;
        scale = mix(0.74, 0.84, smoothHeroScroll);
        intensity = mix(1.0, 0.44, smoothHeroScroll);
      } else if (cssW < 1024) {
        offX = 0.0;
        offY = mix(0.07, 0.03, smoothHeroScroll) + (smoothDocScroll - 0.5) * 0.05;
        scale = mix(0.90, 0.98, smoothHeroScroll);
        intensity = mix(1.0, 0.48, smoothHeroScroll);
      } else {
        offX = 0.0;
        offY = mix(0.07, 0.03, smoothHeroScroll) + (smoothDocScroll - 0.5) * 0.05;
        scale = mix(1.04, 1.16, smoothHeroScroll);
        intensity = mix(1.0, 0.50, smoothHeroScroll);
      }
    }

    // Whole-environment 3D camera shift & orbit responding to pointer, scroll, and mobile ambient drift
    const idleMul = isCoarse ? 2.1 : 1.15;
    const idleCamX = Math.sin(simTime * 0.25) * 0.062 * idleMul;
    const idleCamY = Math.cos(simTime * 0.19) * 0.030 * idleMul + scrollVel * 0.12;
    const desiredCamX = mix(idleCamX, clamp(ptrX * 0.28, -0.30, 0.30), effectiveActive * 0.92);
    const desiredCamY = mix(idleCamY, clamp(ptrY * 0.15, -0.16, 0.16), effectiveActive * 0.92);
    const camSmooth = 1 - Math.exp(-dt * 3.8);
    camShiftX += (desiredCamX - camShiftX) * camSmooth;
    camShiftY += (desiredCamY - camShiftY) * camSmooth;

    const scrollYaw = mode === 'receded' ? (smoothDocScroll - 0.5) * 0.11 : (smoothDocScroll - 0.35) * 0.14;
    const scrollPitch = (mode === 'hero' ? smoothDocScroll * 0.11 : (smoothDocScroll - 0.5) * 0.05) + scrollVel * 0.14;
    const desiredWorldYaw = mix(Math.sin(simTime * 0.22) * 0.036 * idleMul + scrollYaw, clamp(ptrX * 0.13, -0.14, 0.14), effectiveActive * 0.90);
    const desiredWorldPitch = mix(Math.cos(simTime * 0.18) * 0.020 * idleMul + scrollPitch, clamp(-ptrY * 0.07, -0.08, 0.08), effectiveActive * 0.90);
    worldYaw += (desiredWorldYaw - worldYaw) * camSmooth;
    worldPitch += (desiredWorldPitch - worldPitch) * camSmooth;

    const idleSkullYaw = -0.08 + Math.sin(simTime * 0.29) * 0.075 * idleMul + (mode === 'hero' ? (smoothDocScroll - 0.35) * 0.12 : 0.0);
    const idleSkullPitch = 0.04 + Math.cos(simTime * 0.23) * 0.032 * idleMul + (mode === 'hero' ? smoothDocScroll * 0.09 : 0.0) + scrollVel * 0.16;
    const desiredSkullYaw = mix(idleSkullYaw, clamp((ptrX - offX) * 0.34, -0.36, 0.36), effectiveActive * 0.88);
    const desiredSkullPitch = mix(idleSkullPitch, clamp(-(ptrY - offY) * 0.22 + 0.04, -0.20, 0.22), effectiveActive * 0.88);
    const skullSmooth = 1 - Math.exp(-dt * 4.4);
    skullYaw += (desiredSkullYaw - skullYaw) * skullSmooth;
    skullPitch += (desiredSkullPitch - skullPitch) * skullSmooth;

    gl.clearDepth(1.0);
    gl.clear(gl.DEPTH_BUFFER_BIT);

    // PASS 1: Fullscreen volumetric cathedral shafts & floor chasm glow
    gl.disable(gl.DEPTH_TEST);
    gl.disable(gl.BLEND);
    gl.useProgram(atmosProg);
    gl.uniform1f(aLoc.uTime, simTime);
    gl.uniform2f(aLoc.uResolution, width, height);
    gl.uniform2f(aLoc.uCamShift, camShiftX, camShiftY);
    gl.uniform1f(aLoc.uIntensity, intensity);
    gl.uniform1f(aLoc.uPulse, pulseEnergy);
    gl.uniform3f(aLoc.uPulseColor, pulseColor[0], pulseColor[1], pulseColor[2]);
    gl.uniform2f(aLoc.uPulseOrigin, pulseOrigin[0], pulseOrigin[1]);
    gl.bindVertexArray(atmosVao);
    gl.drawArrays(gl.TRIANGLES, 0, 3);

    gl.enable(gl.BLEND);
    gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA);

    // PASS 2: Shattered elliptic rings, receding perspective floor lattice, collapse rain
    gl.disable(gl.DEPTH_TEST);
    gl.useProgram(linesProg);
    gl.uniform1f(lLoc.uTime, simTime);
    gl.uniform2f(lLoc.uResolution, width, height);
    gl.uniform2f(lLoc.uWorldRot, worldYaw, worldPitch);
    gl.uniform2f(lLoc.uCamShift, camShiftX, camShiftY);
    gl.uniform2f(lLoc.uOffset, offX, offY);
    gl.uniform1f(lLoc.uScale, scale);
    gl.uniform2f(lLoc.uPointer, ptrX, ptrY);
    gl.uniform1f(lLoc.uPointerActive, effectiveActive);
    gl.uniform1f(lLoc.uIntensity, intensity);
    gl.bindVertexArray(linesVao);
    gl.drawArrays(gl.LINES, 0, lines.vertexCount);

    // PASS 3: Unified 3D sculpted particle world (skull, monoliths, ribs, cascades, floor ash, foreground bokeh)
    gl.enable(gl.DEPTH_TEST);
    gl.depthFunc(gl.LESS);
    gl.useProgram(worldProg);
    gl.uniform1f(wLoc.uTime, simTime);
    gl.uniform1f(wLoc.uDpr, dpr);
    gl.uniform2f(wLoc.uResolution, width, height);
    gl.uniform2f(wLoc.uWorldRot, worldYaw, worldPitch);
    gl.uniform2f(wLoc.uSkullRot, skullYaw, skullPitch);
    gl.uniform2f(wLoc.uCamShift, camShiftX, camShiftY);
    gl.uniform2f(wLoc.uOffset, offX, offY);
    gl.uniform1f(wLoc.uScale, scale);
    gl.uniform2f(wLoc.uPointer, ptrX, ptrY);
    gl.uniform2f(wLoc.uPointerVel, ptrVelX, ptrVelY);
    gl.uniform1f(wLoc.uPointerActive, effectiveActive);
    gl.uniform1f(wLoc.uIntensity, intensity);
    gl.bindVertexArray(worldVao);
    gl.drawArrays(gl.POINTS, 0, worldCount);
    gl.bindVertexArray(null);
  }

  function tick(ts) {
    rafId = 0;
    if (userPaused || !visibleInViewport || tabHidden || contextLost) return;
    const dt = lastFrameTs ? Math.min((ts - lastFrameTs) / 1000, 0.05) : 0.016;
    lastFrameTs = ts;
    renderFrame(dt);
    rafId = requestAnimationFrame(tick);
  }

  function stopLoop() {
    if (rafId) {
      cancelAnimationFrame(rafId);
      rafId = 0;
    }
    lastFrameTs = 0;
  }

  function syncLoop() {
    if (userPaused || !visibleInViewport || tabHidden || contextLost) {
      stopLoop();
    } else if (!rafId) {
      lastFrameTs = 0;
      rafId = requestAnimationFrame(tick);
    }
  }

  renderFrame(0.016);
  onReady();
  syncLoop();

  return {
    pause() {
      userPaused = true;
      syncLoop();
    },
    resume() {
      userPaused = false;
      syncLoop();
    },
    isPaused() {
      return userPaused;
    },
    setScanning(active) {
      targetScanBoost = active ? 1.0 : 0.0;
    },
    pulse(tone) {
      if (tone === 'pass') pulseColor = [0.29, 0.87, 0.50];
      else if (tone === 'warn') pulseColor = [0.97, 0.72, 0.33];
      else if (tone === 'fail') pulseColor = [1.0, 0.42, 0.38];
      else pulseColor = [0.96, 0.93, 0.89];
      pulseOrigin = [0.0, 0.08];
      pulseEnergy = 1.0;
    },
    destroy() {
      stopLoop();
      observer.disconnect();
      window.removeEventListener('pointerdown', onPointerDown);
      window.removeEventListener('pointermove', onPointerMove);
      document.removeEventListener('pointerleave', onPointerLeave);
      window.removeEventListener('resize', resize);
      window.removeEventListener('pageshow', onPageShow);
      window.visualViewport?.removeEventListener('resize', resize);
      document.removeEventListener('visibilitychange', onVisibility);
    },
  };
}
