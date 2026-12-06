/**
 * cryptodoom — WebGL 2 Volumetric Particle Skull & Falling Cipher-Ash Engine
 * Original procedural anatomical SDF + hardware-accelerated particle erosion.
 * Zero external dependencies. Loaded lazily only after text paint and never
 * when prefers-reduced-motion: reduce is active.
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
  d = smin(d, Math.max(upperTeethBand, 0.22 - pz) + Math.cos(toothAngle * 14.0) * 0.011, 0.022);

  d = smin(d, sdCapsule(ax, py, pz, 0.0, 0.15, 0.53, 0.0, 0.01, 0.60, 0.052), 0.045);

  const ex = ax - 0.24, ey = py - 0.04, ez = pz - 0.47;
  const rex = ex * 0.98877 - ey * 0.14944;
  const rey = ex * 0.14944 + ey * 0.98877;
  d = smax(d, -sdRoundBox(rex, rey, ez, 0, 0, 0, 0.128, 0.098, 0.24, 0.052), 0.032);
  const rimDist = Math.hypot(rex / 0.19, rey / 0.15) - 1.0;
  d = smin(d, Math.hypot(rimDist * 0.16, ez - 0.085) - 0.030, 0.028);
  d = smax(d, -sdRoundBox(rex, rey, ez, 0, 0, -0.02, 0.122, 0.092, 0.25, 0.045), 0.015);

  const ny = py + 0.135;
  const nasalWidth = mix(0.026, 0.095, smoothstep(0.12, -0.09, ny));
  const nasalCutL = sdEllipsoid(ax, py, pz, nasalWidth * 0.52, -0.16, 0.52, nasalWidth * 0.78, 0.115, 0.26);
  const nasalCutTop = sdCapsule(ax, py, pz, 0.0, -0.02, 0.55, 0.0, -0.18, 0.52, 0.048);
  let nasalCavity = smin(nasalCutL, nasalCutTop, 0.028);
  nasalCavity = smax(nasalCavity, -sdRoundBox(ax, py, pz, 0.0, -0.14, 0.46, 0.009, 0.105, 0.15, 0.004), 0.005);
  d = smax(d, -nasalCavity, 0.014);

  const jawDrop = -0.04;
  let jaw = sdEllipsoid(ax, py - jawDrop, pz, 0.0, -0.66, 0.44, 0.20, 0.095, 0.13);
  jaw = smin(jaw, sdCapsule(ax, py - jawDrop, pz, 0.12, -0.65, 0.41, 0.38, -0.54, 0.07, 0.082), 0.068);
  jaw = smin(jaw, sdCapsule(ax, py - jawDrop, pz, 0.38, -0.52, 0.06, 0.42, -0.15, -0.01, 0.064), 0.055);
  const lDentalR = Math.hypot(ax / 0.235, (pz - 0.34) / 0.215);
  const lowerTeethBand = Math.max(Math.abs(lDentalR - 0.90) * 0.20 - 0.040, Math.abs(py - jawDrop + 0.545) - 0.054);
  jaw = smin(jaw, Math.max(lowerTeethBand, 0.24 - pz) + Math.cos(toothAngle * 14.0) * 0.010, 0.018);
  jaw = smax(jaw, -sdEllipsoid(ax, py - jawDrop, pz, 0.0, -0.50, 0.22, 0.26, 0.18, 0.25), 0.038);

  d = Math.min(d, jaw);
  d = smax(d, -sdRoundBox(ax, py, pz, 0.0, -0.515, 0.44, 0.38, 0.020, 0.28, 0.006), 0.008);

  const crackCurve = px - 0.16 - 0.13 * Math.sin(py * 5.2 + 0.5) - 0.03 * Math.sin(py * 21.0);
  if (py > 0.17 && pz > -0.15) {
    d = smax(d, -Math.max(Math.abs(crackCurve) - 0.010, 0.17 - py), 0.005);
  }
  return d;
}

function skullNormal(x, y, z) {
  // Fast 4-tap tetrahedral gradient (33% fewer SDF evaluations)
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
  const inOrbit = (Math.abs(x) > 0.10 && Math.abs(x) < 0.38 && y > -0.07 && y < 0.17 && z < 0.42 && z > 0.12)
    ? smoothstep(0.42, 0.30, z) : 0;
  const inNasal = (Math.abs(x) < 0.10 && y > -0.25 && y < -0.01 && z < 0.49 && z > 0.15)
    ? smoothstep(0.49, 0.37, z) : 0;
  return clamp(1.0 - occ * 2.35, 0.04, 1.0) * (1.0 - Math.max(inOrbit, inNasal) * 0.94);
}

// Fast chunked point cloud generator (finishes in ~110ms across 4-5 frames)
function generateSkullAsync(surfaceCount, cascadeCount) {
  return new Promise((resolve) => {
    let seed = 420203;
    const rand = () => {
      seed = (seed * 1664525 + 1013904223) >>> 0;
      return seed / 4294967296;
    };

    const total = surfaceCount + cascadeCount;
    const data = new Float32Array(total * 10);
    let written = 0;
    let attempts = 0;
    const maxAttempts = surfaceCount * 5;

    function step() {
      const start = performance.now();
      while (written < surfaceCount && attempts < maxAttempts && performance.now() - start < 22) {
        attempts++;
        let x, y, z;
        if (written < surfaceCount * 0.76) {
          const u = (rand() * 2 - 1) * 0.76;
          const v = (rand() * 2 - 1) * 0.92 + 0.04;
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
          let py = cz * 0.90 + 0.04;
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
        const crackCurve = x - 0.16 - 0.13 * Math.sin(y * 5.2 + 0.5) - 0.03 * Math.sin(y * 21.0);
        const nearCrack = (y > 0.17 && z > -0.15) ? smoothstep(0.055, 0.006, Math.abs(crackCurve)) : 0;
        const jawErode = smoothstep(-0.34, -0.78, y);
        const rightDrop = smoothstep(0.16, 0.54, x) * smoothstep(-0.04, -0.62, y);
        const fracture = clamp(Math.max(nearCrack * 0.98, jawErode * 0.90, rightDrop * 0.96), 0, 1);

        // Role: 0 = intact bone, 2 = actively disintegrating right jaw edge, 3 = cranial fracture seam
        const role = (rightDrop > 0.12 && rand() < rightDrop * 0.82) ? 2.0 : (nearCrack > 0.45 ? 3.0 : 0.0);

        const off = written * 10;
        data[off] = x; data[off + 1] = y; data[off + 2] = z;
        data[off + 3] = nx; data[off + 4] = ny; data[off + 5] = nz;
        data[off + 6] = ao; data[off + 7] = fracture; data[off + 8] = rand(); data[off + 9] = role;
        written++;
      }

      if (written < surfaceCount && attempts < maxAttempts) {
        requestAnimationFrame(step);
        return;
      }

      // Build shedding ash cascade cloned from high-fracture skull vertices
      const actualSurface = written;
      let cascadeWritten = 0;
      let guard = 0;
      while (cascadeWritten < cascadeCount && guard < cascadeCount * 8) {
        guard++;
        const srcIdx = Math.floor(rand() * actualSurface);
        const sOff = srcIdx * 10;
        const frac = data[sOff + 7];
        if (rand() > frac * 0.92 + 0.08) continue;
        const dOff = (actualSurface + cascadeWritten) * 10;
        data[dOff] = data[sOff] + (rand() - 0.5) * 0.02;
        data[dOff + 1] = data[sOff + 1];
        data[dOff + 2] = data[sOff + 2] + (rand() - 0.5) * 0.02;
        data[dOff + 3] = data[sOff + 3];
        data[dOff + 4] = data[sOff + 4];
        data[dOff + 5] = data[sOff + 5];
        data[dOff + 6] = Math.max(data[sOff + 6], 0.35);
        data[dOff + 7] = frac;
        data[dOff + 8] = rand();
        data[dOff + 9] = 1.0; // dedicated falling ash stream
        cascadeWritten++;
      }

      resolve({ data: data.subarray(0, (actualSurface + cascadeWritten) * 10), count: actualSurface + cascadeWritten });
    }
    requestAnimationFrame(step);
  });
}

// Background vertical falling gravity-rain streaks (world is falling)
function buildRainStreaks(streakCount) {
  let seed = 9001204;
  const rand = () => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 4294967296;
  };
  const out = new Float32Array(streakCount * 2 * 6);
  for (let i = 0; i < streakCount; i++) {
    const x = rand() * 2.2 - 1.1;
    const ySeed = rand();
    const len = 0.06 + rand() * 0.22;
    const speed = 0.14 + rand() * 0.34;
    const depth = rand();
    const off0 = i * 12;
    const off1 = off0 + 6;
    out[off0] = x; out[off0 + 1] = ySeed; out[off0 + 2] = len; out[off0 + 3] = speed; out[off0 + 4] = depth; out[off0 + 5] = 0.0;
    out[off1] = x; out[off1 + 1] = ySeed; out[off1 + 2] = len; out[off1 + 3] = speed; out[off1 + 4] = depth; out[off1 + 5] = 1.0;
  }
  return { data: out, vertexCount: streakCount * 2 };
}

const SKULL_VS = `#version 300 es
precision highp float;

layout(location = 0) in vec3 aPos;
layout(location = 1) in vec3 aNormal;
layout(location = 2) in vec4 aMeta; // x=ao, y=fracture, z=phase, w=role

uniform float uTime;
uniform float uDpr;
uniform vec2 uResolution;
uniform vec2 uRot;       // yaw, pitch
uniform vec2 uOffset;    // NDC offset for layout placement
uniform float uScale;
uniform vec2 uPointer;   // NDC pointer (-1..1)
uniform vec2 uPointerVel;
uniform float uPointerActive;
uniform float uIntensity; // 1.0 hero, 0.24 receded

out vec3 vColor;
out float vAlpha;
out float vSoft;

void main() {
  float ao = aMeta.x;
  float fracture = aMeta.y;
  float phase = aMeta.z;
  float role = aMeta.w;

  vec3 pos = aPos;
  vec3 nrm = aNormal;

  float fallT = 0.0;
  float ember = 0.0;

  if (role > 0.5 && role < 1.5) {
    // Dedicated continuously falling bone-ash cascade from mandible, cheeks & fracture seam
    float speed = 0.16 + fract(phase * 13.37) * 0.14;
    fallT = fract(uTime * speed + phase);
    float g = fallT * fallT;
    pos.y -= g * 2.15 + fallT * 0.22;
    pos.x += sin(fallT * 6.0 + phase * 41.0) * 0.05 * fallT + (fract(phase * 7.1) - 0.5) * 0.22 * fallT;
    pos.z += (fract(phase * 19.7) - 0.5) * 0.16 * fallT;
    ember = smoothstep(0.24, 0.0, fallT) * smoothstep(0.0, 0.04, fallT) * step(0.64, fract(phase * 29.3));
  } else if (role > 1.5 && role < 2.5) {
    // Disintegrating lower-right cheek & jaw edge slowly shedding and reforming
    float speed = 0.11 + fract(phase * 9.7) * 0.09;
    float cyc = fract(uTime * speed + phase);
    fallT = smoothstep(0.12, 1.0, cyc);
    pos.y -= fallT * fallT * 1.45;
    pos.x += (fract(phase * 5.3) - 0.42) * 0.16 * fallT;
    ember = smoothstep(0.30, 0.02, fallT) * smoothstep(0.01, 0.08, fallT) * step(0.58, fract(phase * 17.1));
  } else if (role > 2.5) {
    // Active cranial fracture fissure ember pulse (slow, gentle — never flashing)
    float pulse = 0.68 + 0.32 * sin(uTime * 0.9 + phase * 18.0);
    ember = pulse * step(0.42, fract(phase * 11.7));
  }

  // Rotate skull smoothly toward cursor
  float cy = cos(uRot.x), sy = sin(uRot.x);
  float cp = cos(uRot.y), sp = sin(uRot.y);
  vec3 p1 = vec3(pos.x * cy + pos.z * sy, pos.y, -pos.x * sy + pos.z * cy);
  vec3 p2 = vec3(p1.x, p1.y * cp - p1.z * sp, p1.y * sp + p1.z * cp);

  vec3 n1 = vec3(nrm.x * cy + nrm.z * sy, nrm.y, -nrm.x * sy + nrm.z * cy);
  vec3 n2 = vec3(n1.x, n1.y * cp - n1.z * sp, n1.y * sp + n1.z * cp);

  p2.y += sin(uTime * 0.55) * 0.018;

  float aspect = uResolution.x / max(uResolution.y, 1.0);
  float camZ = 3.05;
  float invZ = 2.38 / (camZ - p2.z);
  vec2 ndc = vec2(p2.x * invZ * uScale / aspect, p2.y * invZ * uScale) + uOffset;

  // Cursor gravitational fracture field (pushes particles outward + downward, flares ember)
  vec2 delta = ndc - uPointer;
  delta.x *= aspect;
  float dist = length(delta);
  float radius = 0.28;
  float field = uPointerActive * smoothstep(radius, 0.0, dist);
  if (field > 0.001) {
    vec2 dir = dist > 0.001 ? normalize(delta) : vec2(0.0, -1.0);
    float velMag = clamp(length(uPointerVel) * 18.0, 0.0, 1.4);
    float jitter = (fract(phase * 37.3) - 0.5) * 0.5 + 0.75;
    vec2 push = dir * field * (0.045 + velMag * 0.055) * jitter;
    push.y -= field * field * (0.095 + velMag * 0.08) * jitter;
    push += uPointerVel * field * 0.55;
    ndc.x += push.x / aspect;
    ndc.y += push.y;
    ember = max(ember, field * (0.75 + velMag * 0.35));
  }

  // Chiaroscuro bone lighting (crisp museum bone-ivory highlights + abyssal sockets)
  float keyLight = max(0.0, dot(n2, normalize(vec3(-0.34, 0.44, 0.83))));
  float rimLight = pow(clamp(1.0 - max(0.0, n2.z), 0.0, 1.0), 2.0) * max(0.0, n2.x * 0.84 + n2.y * 0.25 + 0.24);
  float fillLight = max(0.0, dot(n2, normalize(vec3(0.25, -0.35, 0.65)))) * 0.22;
  float aoCurve = pow(ao, 1.45);
  float lattice = 0.92 + 0.08 * cos(aPos.x * 46.0) * cos(aPos.y * 46.0);
  float lum = clamp((0.04 + pow(keyLight, 1.1) * 1.08 + rimLight * 0.68 + fillLight) * aoCurve * lattice, 0.015, 1.15);

  float frontVis = smoothstep(-0.30, 0.06, n2.z);

  vec3 boneDark = vec3(0.11, 0.11, 0.13);
  vec3 boneBright = vec3(0.97, 0.95, 0.91);
  vec3 emberCol = vec3(0.98, 0.28, 0.22);
  vec3 col = mix(boneDark, boneBright, clamp(lum, 0.0, 1.0));
  col = mix(col, emberCol, clamp(ember, 0.0, 1.0));

  float fallFade = (role > 0.5 && role < 2.5) ? pow(1.0 - fallT, 1.15) : 1.0;
  float alpha = mix(0.62, 0.98, clamp(lum * 1.1 + ember, 0.0, 1.0)) * fallFade * frontVis * uIntensity;
  if (role > 0.5 && role < 1.5) {
    alpha *= 0.88;
  }

  float depthZ = clamp((1.5 - p2.z) / 3.0, -0.95, 0.95);
  gl_Position = vec4(ndc, depthZ, 1.0);

  float baseSize = mix(2.2, 4.1, clamp(lum, 0.0, 1.0)) * mix(1.0, 0.70, fallT) + ember * 0.95;
  gl_PointSize = clamp(baseSize * uDpr * clamp(uScale, 0.62, 1.25), 1.6, 9.0);

  vColor = col;
  vAlpha = alpha;
  vSoft = (role > 0.5 && role < 1.5) ? 0.42 : 0.24;
}
`;

const SKULL_FS = `#version 300 es
precision highp float;
in vec3 vColor;
in float vAlpha;
in float vSoft;
out vec4 fragColor;

void main() {
  if (vAlpha < 0.02) discard;
  vec2 c = gl_PointCoord - 0.5;
  float r = length(c) * 2.0;
  if (r > 1.0) discard;
  float a = smoothstep(1.0, vSoft, r) * vAlpha;
  fragColor = vec4(vColor, a);
}
`;

const RAIN_VS = `#version 300 es
precision highp float;

layout(location = 0) in float aX;
layout(location = 1) in float aYSeed;
layout(location = 2) in float aLen;
layout(location = 3) in float aSpeed;
layout(location = 4) in float aDepth;
layout(location = 5) in float aIsTail;

uniform float uTime;
uniform vec2 uResolution;
uniform vec2 uPointer;
uniform float uPointerActive;
uniform float uIntensity;

out float vAlpha;
out vec3 vColor;

void main() {
  float aspect = uResolution.x / max(uResolution.y, 1.0);
  float prog = fract(aYSeed + uTime * aSpeed * mix(0.65, 1.15, uIntensity));
  float yHead = 1.25 - prog * 2.50;
  float y = yHead + aIsTail * aLen;
  float x = aX;

  vec2 d = vec2((x - uPointer.x) * aspect, y - uPointer.y);
  float dist = length(d);
  float push = uPointerActive * smoothstep(0.32, 0.0, dist);
  x += sign(d.x + 0.0001) * push * 0.04 / aspect;

  gl_Position = vec4(x, y, 0.98, 1.0);

  float isEmber = step(0.91, aDepth);
  vec3 bone = vec3(0.94, 0.92, 0.88);
  vec3 red = vec3(0.94, 0.27, 0.22);
  vColor = mix(bone, red, isEmber);

  float headAlpha = mix(0.04, 0.14, aDepth) * (1.0 - aIsTail) * uIntensity;
  float edge = smoothstep(1.15, 0.85, abs(y));
  vAlpha = headAlpha * edge;
}
`;

const RAIN_FS = `#version 300 es
precision highp float;
in float vAlpha;
in vec3 vColor;
out vec4 fragColor;

void main() {
  fragColor = vec4(vColor, vAlpha);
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
    alpha: true,
    antialias: false,
    depth: true,
    powerPreference: 'default',
    premultipliedAlpha: false,
  });

  if (!gl) {
    onFallback();
    return null;
  }

  let skullProg, rainProg;
  try {
    skullProg = compileProgram(gl, SKULL_VS, SKULL_FS);
    rainProg = compileProgram(gl, RAIN_VS, RAIN_FS);
  } catch {
    onFallback();
    return null;
  }

  const isCompact = window.innerWidth < 760;
  const surfaceCount = mode === 'receded' ? 8500 : (isCompact ? 11000 : 14500);
  const cascadeCount = mode === 'receded' ? 2400 : (isCompact ? 3400 : 5200);
  const streakCount = mode === 'receded' ? 180 : (isCompact ? 240 : 420);

  const [{ data: skullData, count: skullCount }] = await Promise.all([
    generateSkullAsync(surfaceCount, cascadeCount),
  ]);
  const rain = buildRainStreaks(streakCount);

  const skullVao = gl.createVertexArray();
  gl.bindVertexArray(skullVao);
  const skullBuf = gl.createBuffer();
  gl.bindBuffer(gl.ARRAY_BUFFER, skullBuf);
  gl.bufferData(gl.ARRAY_BUFFER, skullData, gl.STATIC_DRAW);
  const stride = 10 * 4;
  gl.enableVertexAttribArray(0);
  gl.vertexAttribPointer(0, 3, gl.FLOAT, false, stride, 0);
  gl.enableVertexAttribArray(1);
  gl.vertexAttribPointer(1, 3, gl.FLOAT, false, stride, 12);
  gl.enableVertexAttribArray(2);
  gl.vertexAttribPointer(2, 4, gl.FLOAT, false, stride, 24);

  const rainVao = gl.createVertexArray();
  gl.bindVertexArray(rainVao);
  const rainBuf = gl.createBuffer();
  gl.bindBuffer(gl.ARRAY_BUFFER, rainBuf);
  gl.bufferData(gl.ARRAY_BUFFER, rain.data, gl.STATIC_DRAW);
  const rStride = 6 * 4;
  for (let loc = 0; loc < 6; loc++) {
    gl.enableVertexAttribArray(loc);
    gl.vertexAttribPointer(loc, 1, gl.FLOAT, false, rStride, loc * 4);
  }
  gl.bindVertexArray(null);

  const sLoc = {
    uTime: gl.getUniformLocation(skullProg, 'uTime'),
    uDpr: gl.getUniformLocation(skullProg, 'uDpr'),
    uResolution: gl.getUniformLocation(skullProg, 'uResolution'),
    uRot: gl.getUniformLocation(skullProg, 'uRot'),
    uOffset: gl.getUniformLocation(skullProg, 'uOffset'),
    uScale: gl.getUniformLocation(skullProg, 'uScale'),
    uPointer: gl.getUniformLocation(skullProg, 'uPointer'),
    uPointerVel: gl.getUniformLocation(skullProg, 'uPointerVel'),
    uPointerActive: gl.getUniformLocation(skullProg, 'uPointerActive'),
    uIntensity: gl.getUniformLocation(skullProg, 'uIntensity'),
  };
  const rLoc = {
    uTime: gl.getUniformLocation(rainProg, 'uTime'),
    uResolution: gl.getUniformLocation(rainProg, 'uResolution'),
    uPointer: gl.getUniformLocation(rainProg, 'uPointer'),
    uPointerActive: gl.getUniformLocation(rainProg, 'uPointerActive'),
    uIntensity: gl.getUniformLocation(rainProg, 'uIntensity'),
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

  let rotYaw = -0.22, rotPitch = 0.05;
  let simTime = 0.0;
  let lastFrameTs = 0.0;
  let rafId = 0;
  let userPaused = Boolean(options.startPaused);
  let visibleInViewport = true;
  let tabHidden = document.hidden;
  let contextLost = false;

  function onPointerMove(e) {
    const rect = canvas.getBoundingClientRect();
    targetPtrX = ((e.clientX - rect.left) / Math.max(rect.width, 1)) * 2 - 1;
    targetPtrY = -(((e.clientY - rect.top) / Math.max(rect.height, 1)) * 2 - 1);
    targetActive = e.pointerType === 'touch' ? 0.65 : 1.0;
  }

  function onPointerLeave() {
    targetActive = 0.0;
  }

  window.addEventListener('pointermove', onPointerMove, { passive: true });
  document.addEventListener('pointerleave', onPointerLeave, { passive: true });
  window.addEventListener('resize', resize, { passive: true });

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
    simTime += dt;

    const smooth = 1 - Math.exp(-dt * 9.0);
    ptrX += (targetPtrX - ptrX) * smooth;
    ptrY += (targetPtrY - ptrY) * smooth;
    ptrVelX = (ptrX - prevPtrX) * 0.55 + ptrVelX * 0.45;
    ptrVelY = (ptrY - prevPtrY) * 0.55 + ptrVelY * 0.45;
    prevPtrX = ptrX;
    prevPtrY = ptrY;
    ptrActive += (targetActive - ptrActive) * (1 - Math.exp(-dt * 4.5));

    const cssW = width / dpr;
    let offX = 0.36, offY = 0.09, scale = 0.94, intensity = 1.0;
    if (mode === 'receded') {
      offX = cssW < 760 ? 0.0 : 0.46;
      offY = 0.06;
      scale = cssW < 760 ? 0.64 : 0.78;
      intensity = cssW < 760 ? 0.14 : 0.22;
    } else if (cssW < 860) {
      offX = 0.0;
      offY = 0.24;
      scale = 0.66;
      intensity = 0.82;
    } else if (cssW < 1180) {
      offX = 0.34;
      offY = 0.09;
      scale = 0.86;
    }

    const idleYaw = -0.22 + Math.sin(simTime * 0.26) * 0.07;
    const idlePitch = 0.05 + Math.cos(simTime * 0.21) * 0.03;
    const desiredYaw = mix(idleYaw, clamp((ptrX - offX) * 0.42 - 0.12, -0.52, 0.32), ptrActive * 0.85);
    const desiredPitch = mix(idlePitch, clamp(-(ptrY - offY) * 0.24 + 0.04, -0.20, 0.24), ptrActive * 0.85);
    const rotSmooth = 1 - Math.exp(-dt * 3.8);
    rotYaw += (desiredYaw - rotYaw) * rotSmooth;
    rotPitch += (desiredPitch - rotPitch) * rotSmooth;

    gl.clearColor(0.0196, 0.0196, 0.0235, 1.0); // #050506
    gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT);

    gl.enable(gl.BLEND);
    gl.blendFunc(gl.SRC_ALPHA, gl.ONE_MINUS_SRC_ALPHA);

    // 1. Background vertical rain streaks
    gl.disable(gl.DEPTH_TEST);
    gl.useProgram(rainProg);
    gl.uniform1f(rLoc.uTime, simTime);
    gl.uniform2f(rLoc.uResolution, width, height);
    gl.uniform2f(rLoc.uPointer, ptrX, ptrY);
    gl.uniform1f(rLoc.uPointerActive, ptrActive);
    gl.uniform1f(rLoc.uIntensity, intensity);
    gl.bindVertexArray(rainVao);
    gl.drawArrays(gl.LINES, 0, rain.vertexCount);

    // 2. Depth-tested 3D anatomical particle skull + falling ash cascade
    gl.enable(gl.DEPTH_TEST);
    gl.depthFunc(gl.LESS);
    gl.useProgram(skullProg);
    gl.uniform1f(sLoc.uTime, simTime);
    gl.uniform1f(sLoc.uDpr, dpr);
    gl.uniform2f(sLoc.uResolution, width, height);
    gl.uniform2f(sLoc.uRot, rotYaw, rotPitch);
    gl.uniform2f(sLoc.uOffset, offX, offY);
    gl.uniform1f(sLoc.uScale, scale);
    gl.uniform2f(sLoc.uPointer, ptrX, ptrY);
    gl.uniform2f(sLoc.uPointerVel, ptrVelX, ptrVelY);
    gl.uniform1f(sLoc.uPointerActive, ptrActive);
    gl.uniform1f(sLoc.uIntensity, intensity);
    gl.bindVertexArray(skullVao);
    gl.drawArrays(gl.POINTS, 0, skullCount);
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
    destroy() {
      stopLoop();
      observer.disconnect();
      window.removeEventListener('pointermove', onPointerMove);
      document.removeEventListener('pointerleave', onPointerLeave);
      window.removeEventListener('resize', resize);
      document.removeEventListener('visibilitychange', onVisibility);
    },
  };
}
