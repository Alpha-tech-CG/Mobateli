import type { MetadataRoute } from "next";

/** Web app manifest: CodeGate installs as an app on desktop and mobile. */
export default function manifest(): MetadataRoute.Manifest {
  return {
    id: "/dashboard",
    name: "CodeGate",
    short_name: "CodeGate",
    description: "La sécurité de tout votre code, écrit par des développeurs ou généré par IA, avant la production.",
    lang: "fr",
    start_url: "/dashboard",
    scope: "/",
    display: "standalone",
    orientation: "any",
    background_color: "#ffffff",
    theme_color: "#bb3e2c",
    categories: ["security", "developer", "productivity"],
    icons: [
      { src: "/icons/icon-192.png", sizes: "192x192", type: "image/png", purpose: "any" },
      { src: "/icons/icon-512.png", sizes: "512x512", type: "image/png", purpose: "any" },
      { src: "/icons/maskable-192.png", sizes: "192x192", type: "image/png", purpose: "maskable" },
      { src: "/icons/maskable-512.png", sizes: "512x512", type: "image/png", purpose: "maskable" },
    ],
    shortcuts: [
      { name: "Vulnérabilités", url: "/vulnerabilities", icons: [{ src: "/icons/icon-192.png", sizes: "192x192" }] },
      { name: "Pull requests", url: "/pull-requests", icons: [{ src: "/icons/icon-192.png", sizes: "192x192" }] },
    ],
  };
}
