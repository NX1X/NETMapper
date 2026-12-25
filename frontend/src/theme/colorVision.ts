// Colour-vision helpers for palette checks: CIELAB, the CIEDE2000 colour
// difference and a simulation of the three full dichromacies (Machado,
// Oliveira and Fernandes 2009, severity 1.0, applied in linear sRGB).
//
// Used by the palette tests (dataviz.test.ts), not at runtime.

import { parseHex, toHex } from './contrast';

export type VisionKind = 'normal' | 'deuteranopia' | 'protanopia' | 'tritanopia';
export const VISION_KINDS: VisionKind[] = ['normal', 'deuteranopia', 'protanopia', 'tritanopia'];

type Matrix = [[number, number, number], [number, number, number], [number, number, number]];

const MACHADO: Record<Exclude<VisionKind, 'normal'>, Matrix> = {
  deuteranopia: [
    [0.367322, 0.860646, -0.227968],
    [0.280085, 0.672501, 0.047413],
    [-0.01182, 0.04294, 0.968881],
  ],
  protanopia: [
    [0.152286, 1.052583, -0.204868],
    [0.114503, 0.786281, 0.099216],
    [-0.003882, -0.048116, 1.051998],
  ],
  tritanopia: [
    [1.255528, -0.076749, -0.178779],
    [-0.078411, 0.930809, 0.147602],
    [0.004733, 0.691367, 0.3039],
  ],
};

function rgb(hex: string): [number, number, number] {
  const v = parseHex(hex);
  if (!v) throw new Error(`not a hex colour: ${hex}`);
  return v;
}

const toLinear = (c: number) => {
  const s = c / 255;
  return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
};
const fromLinear = (c: number) => {
  const v = Math.min(1, Math.max(0, c));
  return 255 * (v <= 0.0031308 ? 12.92 * v : 1.055 * v ** (1 / 2.4) - 0.055);
};

/** How a colour looks with the given colour vision. */
export function simulate(hex: string, kind: VisionKind): string {
  if (kind === 'normal') return toHex(rgb(hex));
  const m = MACHADO[kind];
  const [r, g, b] = rgb(hex).map(toLinear);
  return toHex(m.map((row) => fromLinear(row[0] * r + row[1] * g + row[2] * b)) as [number, number, number]);
}

/** CIELAB (D65) of a hex colour. */
export function toLab(hex: string): [number, number, number] {
  const [r, g, b] = rgb(hex).map(toLinear);
  const x = (0.4124564 * r + 0.3575761 * g + 0.1804375 * b) / 0.95047;
  const y = 0.2126729 * r + 0.7151522 * g + 0.072175 * b;
  const z = (0.0193339 * r + 0.119192 * g + 0.9503041 * b) / 1.08883;
  const f = (t: number) => (t > 216 / 24389 ? Math.cbrt(t) : ((24389 / 27) * t + 16) / 116);
  const [fx, fy, fz] = [f(x), f(y), f(z)];
  return [116 * fy - 16, 500 * (fx - fy), 200 * (fy - fz)];
}

/** LCh hue angle in degrees and chroma of a hex colour. */
export function hueChroma(hex: string): { hue: number; chroma: number } {
  const [, a, b] = toLab(hex);
  return { hue: ((Math.atan2(b, a) * 180) / Math.PI + 360) % 360, chroma: Math.hypot(a, b) };
}

const rad = (d: number) => (d * Math.PI) / 180;

/** CIEDE2000 colour difference. About 2 is just noticeable; 10 or more is clearly different. */
export function deltaE2000(hex1: string, hex2: string): number {
  const [L1, a1, b1] = toLab(hex1);
  const [L2, a2, b2] = toLab(hex2);
  const Cb = (Math.hypot(a1, b1) + Math.hypot(a2, b2)) / 2;
  const G = 0.5 * (1 - Math.sqrt(Cb ** 7 / (Cb ** 7 + 25 ** 7)));
  const a1p = (1 + G) * a1;
  const a2p = (1 + G) * a2;
  const C1p = Math.hypot(a1p, b1);
  const C2p = Math.hypot(a2p, b2);
  const h1p = ((Math.atan2(b1, a1p) * 180) / Math.PI + 360) % 360;
  const h2p = ((Math.atan2(b2, a2p) * 180) / Math.PI + 360) % 360;
  const dLp = L2 - L1;
  const dCp = C2p - C1p;
  let dhp = 0;
  if (C1p * C2p !== 0) {
    dhp = h2p - h1p;
    if (dhp > 180) dhp -= 360;
    else if (dhp < -180) dhp += 360;
  }
  const dHp = 2 * Math.sqrt(C1p * C2p) * Math.sin(rad(dhp / 2));
  const Lbp = (L1 + L2) / 2;
  const Cbp = (C1p + C2p) / 2;
  let hbp: number;
  if (C1p * C2p === 0) hbp = h1p + h2p;
  else if (Math.abs(h1p - h2p) <= 180) hbp = (h1p + h2p) / 2;
  else if (h1p + h2p < 360) hbp = (h1p + h2p + 360) / 2;
  else hbp = (h1p + h2p - 360) / 2;
  const T =
    1 -
    0.17 * Math.cos(rad(hbp - 30)) +
    0.24 * Math.cos(rad(2 * hbp)) +
    0.32 * Math.cos(rad(3 * hbp + 6)) -
    0.2 * Math.cos(rad(4 * hbp - 63));
  const dTheta = 30 * Math.exp(-(((hbp - 275) / 25) ** 2));
  const Rc = 2 * Math.sqrt(Cbp ** 7 / (Cbp ** 7 + 25 ** 7));
  const Sl = 1 + (0.015 * (Lbp - 50) ** 2) / Math.sqrt(20 + (Lbp - 50) ** 2);
  const Sc = 1 + 0.045 * Cbp;
  const Sh = 1 + 0.015 * Cbp * T;
  const Rt = -Math.sin(rad(2 * dTheta)) * Rc;
  return Math.sqrt((dLp / Sl) ** 2 + (dCp / Sc) ** 2 + (dHp / Sh) ** 2 + Rt * (dCp / Sc) * (dHp / Sh));
}

/** Smallest CIEDE2000 difference between any two colours, as seen with `kind`. */
export function minPairDistance(colors: string[], kind: VisionKind): { distance: number; pair: [string, string] } {
  let best = { distance: Infinity, pair: ['', ''] as [string, string] };
  for (let i = 0; i < colors.length; i++) {
    for (let j = i + 1; j < colors.length; j++) {
      const d = deltaE2000(simulate(colors[i], kind), simulate(colors[j], kind));
      if (d < best.distance) best = { distance: d, pair: [colors[i], colors[j]] };
    }
  }
  return best;
}
