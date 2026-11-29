// Generate the PWA icons from the logo. Run: node scripts/pwa-icons.mjs <path-to-sharp>
// (sharp ships with Next; the icons are committed, so this only runs when the logo changes.)
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
const web = join(here, "..", "apps", "web", "public");
const sharp = createRequire(import.meta.url)(process.argv[2] ?? "sharp");
const logo = join(web, "logo.webp");

for (const size of [192, 512]) {
  await sharp(logo).resize(size, size).png().toFile(join(web, "icons", `icon-${size}.png`));
  // Maskable: the logo inside the 80 % safe zone, on the brand background.
  const inner = Math.round(size * 0.7);
  const pad = Math.round((size - inner) / 2);
  await sharp(logo)
    .resize(inner, inner)
    .extend({ top: pad, bottom: size - inner - pad, left: pad, right: size - inner - pad, background: "#ffffff" })
    .png()
    .toFile(join(web, "icons", `maskable-${size}.png`));
}
await sharp(logo).resize(180, 180).flatten({ background: "#ffffff" }).png().toFile(join(web, "icons", "apple-touch-icon.png"));
console.log("icons written");
