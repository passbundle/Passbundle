// The pictures that link previews and search engines show for passbundle.com,
// drawn from the logo itself as styles.css draws it (.brand-tile, with the
// lock from build.mjs's MARK): nothing from anyone else, and no image tools.
// build.mjs writes both into dist on every build:
//   social.png  1200 by 630, the logo's tile on the site's light ground, for
//               Open Graph and Twitter cards
//   logo.png    512 by 512, the tile alone, for the Organization in the
//               homepage's structured data
import zlib from "node:zlib";

// The tile at 34 pixels, as styles.css has it: a 10-pixel corner, the lock
// 15 by 18 in the middle (the 26 by 32 drawing at 0.5625), a sheen from the
// top left, a light top edge, a shaded bottom edge, and a soft shadow under it.
const TILE = 34;
const CORNER = 10 / TILE;
const LOCK_SCALE = 0.5625 / TILE;
const EMERALD = [14, 122, 90];
const GROUND = [250, 250, 248];
const SHADOW = [14, 19, 17];

/** The drawing's outlines as polygons, from an SVG path with M, L, H, V, A, and Z (absolute or relative). */
function outlines(d) {
  const tokens = d.match(/[a-zA-Z]|-?(?:\d+\.?\d*|\.\d+)/g);
  const polys = [];
  let poly = null;
  let x = 0;
  let y = 0;
  let i = 0;
  let cmd = "";
  const num = () => Number(tokens[i++]);
  while (i < tokens.length) {
    if (/[a-zA-Z]/.test(tokens[i])) cmd = tokens[i++];
    const rel = cmd === cmd.toLowerCase();
    switch (cmd.toUpperCase()) {
      case "M": {
        const nx = num() + (rel ? x : 0);
        const ny = num() + (rel ? y : 0);
        [x, y] = [nx, ny];
        poly = [[x, y]];
        polys.push(poly);
        cmd = rel ? "l" : "L";
        break;
      }
      case "L": {
        const nx = num() + (rel ? x : 0);
        const ny = num() + (rel ? y : 0);
        [x, y] = [nx, ny];
        poly.push([x, y]);
        break;
      }
      case "H":
        x = num() + (rel ? x : 0);
        poly.push([x, y]);
        break;
      case "V":
        y = num() + (rel ? y : 0);
        poly.push([x, y]);
        break;
      case "A": {
        const [rx, ry, rot, large, sweep] = [num(), num(), num(), num(), num()];
        const nx = num() + (rel ? x : 0);
        const ny = num() + (rel ? y : 0);
        if (rot !== 0) throw new Error("card.mjs: rotated arcs aren't supported");
        poly.push(...arc(x, y, rx, ry, large, sweep, nx, ny));
        [x, y] = [nx, ny];
        break;
      }
      case "Z":
        [x, y] = poly[0];
        break;
      default:
        throw new Error(`card.mjs: path command ${cmd} isn't supported`);
    }
  }
  return polys;
}

/** An unrotated elliptical arc as points, by the SVG specification's center parameterization (F.6.5). */
function arc(x1, y1, rx, ry, large, sweep, x2, y2) {
  const dx = (x1 - x2) / 2;
  const dy = (y1 - y2) / 2;
  const grow = Math.max(1, Math.sqrt((dx * dx) / (rx * rx) + (dy * dy) / (ry * ry)));
  rx *= grow;
  ry *= grow;
  const num = rx * rx * ry * ry - rx * rx * dy * dy - ry * ry * dx * dx;
  const den = rx * rx * dy * dy + ry * ry * dx * dx;
  const k = (large === sweep ? -1 : 1) * Math.sqrt(Math.max(0, num / den));
  const cx = (k * rx * dy) / ry + (x1 + x2) / 2;
  const cy = (-k * ry * dx) / rx + (y1 + y2) / 2;
  const start = Math.atan2((y1 - cy) / ry, (x1 - cx) / rx);
  let delta = Math.atan2((y2 - cy) / ry, (x2 - cx) / rx) - start;
  if (sweep && delta < 0) delta += 2 * Math.PI;
  if (!sweep && delta > 0) delta -= 2 * Math.PI;
  const steps = Math.max(2, Math.ceil(Math.abs(delta) / (Math.PI / 90)));
  const points = [];
  for (let s = 1; s <= steps; s++) {
    const a = start + (delta * s) / steps;
    points.push([cx + rx * Math.cos(a), cy + ry * Math.sin(a)]);
  }
  return points;
}

/** How much of each pixel the polygons cover (even-odd), 0 to 1, with 8 rows a pixel and exact coverage across. */
function cover(polys, w, h, place) {
  const ROWS = 8;
  const coverage = new Float32Array(w * h);
  const edges = [];
  for (const poly of polys) {
    for (let p = 0; p < poly.length; p++) {
      const [x0, y0] = place(poly[p]);
      const [x1, y1] = place(poly[(p + 1) % poly.length]);
      if (y0 !== y1) edges.push([x0, y0, x1, y1]);
    }
  }
  const top = Math.max(0, Math.floor(Math.min(...edges.map((e) => Math.min(e[1], e[3])))));
  const bottom = Math.min(h, Math.ceil(Math.max(...edges.map((e) => Math.max(e[1], e[3])))));
  for (let py = top; py < bottom; py++) {
    for (let r = 0; r < ROWS; r++) {
      const y = py + (r + 0.5) / ROWS;
      const xs = [];
      for (const [x0, y0, x1, y1] of edges) {
        if (y >= Math.min(y0, y1) && y < Math.max(y0, y1)) xs.push(x0 + ((y - y0) * (x1 - x0)) / (y1 - y0));
      }
      xs.sort((a, b) => a - b);
      for (let j = 0; j + 1 < xs.length; j += 2) {
        const a = Math.max(0, xs[j]);
        const b = Math.min(w, xs[j + 1]);
        if (b <= a) continue;
        const ia = Math.floor(a);
        const ib = Math.floor(b);
        const row = py * w;
        if (ia === ib) {
          coverage[row + ia] += (b - a) / ROWS;
          continue;
        }
        coverage[row + ia] += (ia + 1 - a) / ROWS;
        for (let px = ia + 1; px < ib; px++) coverage[row + px] += 1 / ROWS;
        if (ib < w) coverage[row + ib] += (b - ib) / ROWS;
      }
    }
  }
  return coverage;
}

/** Signed distance from a point to a rounded square: negative inside. */
function roundedSquare(px, py, x, y, size, radius) {
  const half = size / 2;
  const qx = Math.abs(px - (x + half)) - half + radius;
  const qy = Math.abs(py - (y + half)) - half + radius;
  return Math.hypot(Math.max(qx, 0), Math.max(qy, 0)) + Math.min(Math.max(qx, qy), 0) - radius;
}

/** The complementary error function, to within about 1e-7 (Abramowitz and Stegun 7.1.26). */
function erfc(v) {
  const z = Math.abs(v);
  const t = 1 / (1 + 0.3275911 * z);
  const r = t * (0.254829592 + t * (-0.284496736 + t * (1.421413741 + t * (-1.453152027 + t * 1.061405429)))) * Math.exp(-z * z);
  return v >= 0 ? r : 2 - r;
}

const clamp = (v) => Math.min(1, Math.max(0, v));
const mix = (a, b, t) => a.map((c, k) => c + (b[k] - c) * t);

/**
 * The tile at (x, y), `size` pixels square, on an image w by h: each
 * pixel's color, and how much the tile and its shadow cover it.
 */
function drawTile(w, h, x, y, size, mark, shadow) {
  const unit = size / TILE;
  const radius = size * CORNER;
  const scale = size * LOCK_SCALE;
  const lockX = x + (size - 26 * scale) / 2;
  const lockY = y + (size - 32 * scale) / 2;
  const lock = cover(outlines(mark), w, h, ([px, py]) => [lockX + px * scale, lockY + py * scale]);
  const sigma = 3 * unit;
  const pixels = [];
  for (let py = 0; py < h; py++) {
    for (let px = 0; px < w; px++) {
      const cx = px + 0.5;
      const cy = py + 0.5;
      const inside = clamp(0.5 - roundedSquare(cx, cy, x, y, size, radius));
      // box-shadow: 0 2px 6px rgb(14 19 17 / 0.25).
      const dropped = shadow ? 0.25 * 0.5 * erfc(roundedSquare(cx, cy - 2 * unit, x, y, size, radius) / (sigma * Math.SQRT2)) : 0;
      if (inside === 0) {
        pixels.push([SHADOW, 0, dropped]);
        continue;
      }
      // radial-gradient(120% 90% at 28% 18%, white 0.32, white 0 at 58%).
      const t = Math.hypot((cx - (x + 0.28 * size)) / (1.2 * size), (cy - (y + 0.18 * size)) / (0.9 * size));
      let color = mix(EMERALD, [255, 255, 255], 0.32 * clamp(1 - t / 0.58));
      // inset 0 1px 0 rgb(255 255 255 / 0.35): the light top edge.
      color = mix(color, [255, 255, 255], 0.35 * clamp(0.5 + roundedSquare(cx, cy - unit, x, y, size, radius)));
      // inset 0 -2px 3px rgb(0 0 0 / 0.2): the shaded bottom edge.
      const below = roundedSquare(cx, cy + 2 * unit, x, y, size, radius);
      color = mix(color, [0, 0, 0], 0.2 * clamp((below + 1.5 * unit) / (3 * unit)));
      color = mix(color, [255, 255, 255], clamp(lock[py * w + px]));
      pixels.push([color, inside, dropped]);
    }
  }
  return pixels;
}

/** A PNG file: 8-bit RGB, or RGBA with `alpha`. */
function png(w, h, rows, alpha) {
  const channels = alpha ? 4 : 3;
  const raw = Buffer.alloc((w * channels + 1) * h);
  for (let py = 0; py < h; py++) {
    const at = py * (w * channels + 1);
    raw[at] = 0;
    for (let px = 0; px < w; px++) {
      const value = rows[py * w + px];
      for (let k = 0; k < channels; k++) raw[at + 1 + px * channels + k] = Math.round(value[k]);
    }
  }
  const chunk = (type, data) => {
    const body = Buffer.concat([Buffer.from(type, "ascii"), data]);
    const length = Buffer.alloc(4);
    length.writeUInt32BE(data.length);
    const crc = Buffer.alloc(4);
    crc.writeUInt32BE(zlib.crc32(body));
    return Buffer.concat([length, body, crc]);
  };
  const header = Buffer.alloc(13);
  header.writeUInt32BE(w, 0);
  header.writeUInt32BE(h, 4);
  header[8] = 8;
  header[9] = alpha ? 6 : 2;
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk("IHDR", header),
    chunk("IDAT", zlib.deflateSync(raw, { level: 9 })),
    chunk("IEND", Buffer.alloc(0)),
  ]);
}

export const SOCIAL = { file: "social.png", width: 1200, height: 630 };
export const LOGO = { file: "logo.png", width: 512, height: 512 };

/** social.png: the tile, 300 pixels, in the middle of the site's light ground, so a square crop keeps it. */
export function socialCard(mark) {
  const { width: w, height: h } = SOCIAL;
  const size = 300;
  const tile = drawTile(w, h, (w - size) / 2, (h - size) / 2, size, mark, true);
  const rows = tile.map(([color, inside, dropped]) => mix(mix(GROUND, SHADOW, dropped), color, inside));
  return png(w, h, rows, false);
}

/** logo.png: the tile filling the square, its corners clear. */
export function logo(mark) {
  const { width: w, height: h } = LOGO;
  const tile = drawTile(w, h, 0, 0, w, mark, false);
  return png(w, h, tile.map(([color, inside]) => [...color, 255 * inside]), true);
}
