// Service worker: keeps the app and its data on the device so checks work offline.
// App files: cache first (a new VERSION replaces them). Data files (trust policy, registry
// snapshot, schemas): network first, so the registry copy is refreshed whenever online.
// The PDF reader (pkg-pdf/) is not fetched at install, to keep the first visit light: it is
// cached the first time a PDF is opened.

const VERSION = "rl-verifier-v3";
const APP = [
  "./",
  "index.html",
  "style.css",
  "app.js",
  "worker.js",
  "icon.svg",
  "manifest.webmanifest",
  "pkg/rl_wasm.js",
  "pkg/rl_wasm_bg.wasm",
];
const DATA = ["data/trust.toml", "data/registry.snapshot", "data/schemas.json"];

self.addEventListener("install", (e) => {
  e.waitUntil(
    caches.open(VERSION).then((c) => c.addAll(APP).then(() => c.addAll(DATA).catch(() => {}))),
  );
  self.skipWaiting();
});

self.addEventListener("activate", (e) => {
  e.waitUntil(
    caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== VERSION).map((k) => caches.delete(k)))),
  );
  self.clients.claim();
});

self.addEventListener("fetch", (e) => {
  const url = new URL(e.request.url);
  if (e.request.method !== "GET" || url.origin !== location.origin) return;
  // The log's online answers must be fresh: never cache them.
  if (url.pathname.includes("/v1/")) return;
  if (url.pathname.includes("/data/")) {
    e.respondWith(
      fetch(e.request)
        .then((r) => {
          if (r.ok) {
            const copy = r.clone();
            caches.open(VERSION).then((c) => c.put(url.pathname.slice(url.pathname.indexOf("data/")), copy));
          }
          return r;
        })
        .catch(() => caches.match(url.pathname.slice(url.pathname.indexOf("data/")))),
    );
    return;
  }
  const lazy = url.pathname.includes("/pkg-pdf/");
  e.respondWith(
    caches.match(e.request, { ignoreSearch: true }).then(
      (r) =>
        r ??
        fetch(e.request).then((resp) => {
          if (lazy && resp.ok) {
            const copy = resp.clone();
            caches.open(VERSION).then((c) => c.put(e.request, copy));
          }
          return resp;
        }),
    ),
  );
});
