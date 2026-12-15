/* Draws the app icons from one design and writes the PNGs to public/. Run after changing the design:
     node scripts/icons.mjs
   It needs Playwright and its Chromium (npm i -D playwright && npx playwright install chromium); they are not dependencies of the Worker. The SVGs are written too and are the source of truth. */
import { readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";

const BG = "#191919", BLUE = "#338ced", GREEN = "#0aac23";

// The artwork, drawn on a 512 grid: the page's visits sparkline over its 24-hour status strip.
// It is drawn a little off-centre, so it is moved to the middle first; scale then sizes it around the centre (maskable icons must keep it inside the middle 80% circle).
function art(scale = 1, { strip = true } = {}) {
  const line = strip ? "120,262 172,226 216,242 262,196 306,214 350,168" : "96,330 160,262 214,290 272,206 326,236 380,150";
  const dot = strip ? [388, 146] : [404, 118];
  const sw = strip ? 28 : 44, r = strip ? 30 : 46;
  const cells = strip ? [0, 1, 2, 3, 4].map(i => `<rect x="${120 + i * 56}" y="306" width="48" height="56" rx="10" fill="${GREEN}"/>`).join("") : "";
  return `<g transform="translate(256 256) scale(${scale}) translate(${strip ? "-262 -239" : "-262 -212"})">
  <polyline points="${line} ${dot.join(",")}" fill="none" stroke="${BLUE}" stroke-width="${sw}" stroke-linecap="round" stroke-linejoin="round"/>
  <circle cx="${dot[0]}" cy="${dot[1]}" r="${r + 12}" fill="${BG}"/><circle cx="${dot[0]}" cy="${dot[1]}" r="${r}" fill="${BLUE}"/>
  ${cells}</g>`;
}
const svg = (body, bg) => `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512">${bg}${body}</svg>\n`;
const FULL = `<rect width="512" height="512" fill="${BG}"/>`, ROUND = `<rect width="512" height="512" rx="112" fill="${BG}"/>`;

export const DESIGNS = {
  "icon.svg": svg(art(1.2), ROUND),            // browsers and desktop installs: rounded tile, transparent corners
  "icon-full.svg": svg(art(1.15), FULL),        // iOS: square and opaque, iOS rounds the corners itself
  "icon-maskable.svg": svg(art(0.92), FULL),   // Android: full bleed, artwork inside the safe zone
  "favicon.svg": svg(art(0.95, { strip: false }), ROUND),   // 16-32 px: the sparkline alone, bolder
};
const PNGS = [
  ["icons/icon-192.png", "icon.svg", 192], ["icons/icon-512.png", "icon.svg", 512],
  ["icons/maskable-192.png", "icon-maskable.svg", 192], ["icons/maskable-512.png", "icon-maskable.svg", 512],
  ["apple-touch-icon.png", "icon-full.svg", 180], ["icons/favicon-32.png", "favicon.svg", 32],
];

if (import.meta.url === `file://${process.argv[1]}`) {
  const out = new URL("../public/", import.meta.url);
  for (const [name, s] of Object.entries(DESIGNS)) writeFileSync(new URL("icons/" + name, out), s);
  const { chromium } = await import("playwright").catch(() => createRequire(import.meta.url)("playwright"));   // a global install works too
  const browser = await chromium.launch(), pg = await browser.newPage();
  for (const [file, design, size] of PNGS) {
    await pg.setViewportSize({ width: size, height: size });
    await pg.setContent(`<style>*{margin:0}body{background:transparent}img{display:block;width:${size}px;height:${size}px}</style>
      <img src="data:image/svg+xml;base64,${Buffer.from(DESIGNS[design]).toString("base64")}">`);
    await pg.locator("img").screenshot({ path: new URL(file, out).pathname, omitBackground: true });
    console.log(file);
  }
  await browser.close();
  // favicon.ico for browsers that ask for it by name: an ICO wrapper around the 32 px PNG.
  const png = readFileSync(new URL("icons/favicon-32.png", out)), ico = Buffer.alloc(22);
  ico.writeUInt16LE(1, 2); ico.writeUInt16LE(1, 4); ico[6] = 32; ico[7] = 32; ico.writeUInt16LE(1, 10); ico.writeUInt16LE(32, 12);
  ico.writeUInt32LE(png.length, 14); ico.writeUInt32LE(22, 18);
  writeFileSync(new URL("favicon.ico", out), Buffer.concat([ico, png])); console.log("favicon.ico");
}
