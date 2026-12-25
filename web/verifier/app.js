// Results Log web verifier: scans a QR code and checks it offline with the Rust verifier
// compiled to WebAssembly. Data files (trust policy, registry snapshot, schemas) are fetched
// once and cached by the service worker, so the app works without a network afterwards.

import init, { Verifier, is_results_log_code } from "./pkg/rl_wasm.js";

const $ = (id) => document.getElementById(id);
const show = (id, on = true) => { $(id).hidden = !on; };
const screens = ["loading", "setup-error", "home", "camera", "result"];
const screen = (name) => screens.forEach((s) => show(s, s === name));

let verifier = null;
let stream = null;
let scanning = false;
let detector = null;

// The Rust QR decoder runs in a worker: it takes seconds on large codes and would freeze the page.
let worker = null;
let nextId = 0;
const pending = new Map();
function scanInWorker(rgba, width, height) {
  if (!worker) {
    worker = new Worker("worker.js", { type: "module" });
    worker.onmessage = (e) => {
      pending.get(e.data.id)?.(e.data.text);
      pending.delete(e.data.id);
    };
  }
  const id = nextId++;
  return new Promise((resolve) => {
    pending.set(id, resolve);
    worker.postMessage({ id, rgba, width, height }, [rgba]);
  });
}

function fmtTime(t) {
  return new Date(t * 1000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

async function fetchData(name, binary) {
  const r = await fetch(`data/${name}`, { cache: "no-cache" }).catch(() => fetch(`data/${name}`));
  if (!r.ok) throw new Error(`data/${name}: HTTP ${r.status}`);
  return binary ? new Uint8Array(await r.arrayBuffer()) : r.text();
}

async function start() {
  try {
    await init();
    const [trust, registry, schemas] = await Promise.all([
      fetchData("trust.toml"),
      fetchData("registry.snapshot", true),
      fetchData("schemas.json").catch(() => null),
    ]);
    verifier = new Verifier(trust, registry, schemas);
    const asOf = verifier.registry_as_of;
    $("registry-info").textContent =
      `Issuer registry: ${verifier.registry_issuers} issuer(s)` + (asOf ? `, as of ${fmtTime(asOf)}.` : ".");
    if ("BarcodeDetector" in window) {
      const formats = await BarcodeDetector.getSupportedFormats().catch(() => []);
      if (formats.includes("qr_code")) detector = new BarcodeDetector({ formats: ["qr_code"] });
    }
    screen("home");
  } catch (e) {
    $("setup-error-text").textContent = String(e.message || e);
    screen("setup-error");
  }
  if ("serviceWorker" in navigator) navigator.serviceWorker.register("sw.js").catch(() => {});
}

function scanStatus(msg) {
  $("scan-status").textContent = msg;
  show("scan-status", !!msg);
}

function scanError(msg) {
  $("scan-error").textContent = msg;
  show("scan-error", !!msg);
}

// --- Decoding -------------------------------------------------------------------------------

function pick(codes) {
  return codes.find(is_results_log_code) ?? codes[0] ?? null;
}

async function decode(source, w, h, maxSide = 1200) {
  if (detector) {
    try {
      const found = await detector.detect(source);
      const text = pick(found.map((b) => b.rawValue));
      if (text) return text;
    } catch { /* fall back to the Rust decoder */ }
  }
  const canvas = $("canvas");
  // The Rust decoder is slower: scale large images down.
  const scale = Math.min(1, maxSide / Math.max(w, h));
  canvas.width = Math.round(w * scale);
  canvas.height = Math.round(h * scale);
  const ctx = canvas.getContext("2d", { willReadFrequently: true });
  ctx.drawImage(source, 0, 0, canvas.width, canvas.height);
  const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
  return scanInWorker(img.data.buffer, canvas.width, canvas.height);
}

// --- Camera ---------------------------------------------------------------------------------

async function startCamera() {
  scanError("");
  if (!navigator.mediaDevices?.getUserMedia) {
    scanError("This browser cannot use the camera here. Use “Choose a photo” instead (the camera needs an https:// address).");
    return;
  }
  try {
    stream = await navigator.mediaDevices.getUserMedia({
      video: { facingMode: "environment", width: { ideal: 1920 }, height: { ideal: 1080 } },
      audio: false,
    });
  } catch (e) {
    scanError(`Camera not available: ${e.message}. You can use “Choose a photo” instead.`);
    return;
  }
  const video = $("video");
  video.srcObject = stream;
  await video.play();
  screen("camera");
  scanning = true;
  loop();
}

function stopCamera() {
  scanning = false;
  stream?.getTracks().forEach((t) => t.stop());
  stream = null;
}

async function loop() {
  const video = $("video");
  while (scanning) {
    if (video.readyState >= 2) {
      // Camera frames: the code fills much of the frame, so a smaller image is enough.
      const text = await decode(video, video.videoWidth, video.videoHeight, 900);
      if (text && scanning) {
        if (is_results_log_code(text)) {
          stopCamera();
          check(text);
          return;
        }
      }
    }
    await new Promise((r) => setTimeout(r, detector ? 120 : 250));
  }
}

// --- Results --------------------------------------------------------------------------------

function check(text) {
  const report = JSON.parse(verifier.verify(text, Date.now() / 1000));
  render(report);
  if (navigator.vibrate) navigator.vibrate(report.status === "valid_offline" ? 60 : [60, 60, 60]);
}

function render(r) {
  $("verdict").className = `verdict ${r.status}`;
  $("headline").textContent = r.headline;
  $("message").textContent = r.message;
  const d = r.details;
  show("details", !!d);
  if (d) {
    show("unverified", r.status === "invalid");
    const i = d.issuer;
    $("issuer").textContent = i.registered ? `${i.name} (${i.domain}, ${i.country})` : i.name;
    $("doc-title").textContent = d.document.title ?? d.document.schema ?? `Document type ${d.document.type}`;
    const dl = $("claims");
    dl.replaceChildren();
    for (const c of d.claims) {
      const dt = document.createElement("dt");
      dt.textContent = c.label;
      const dd = document.createElement("dd");
      dd.textContent = c.value;
      dl.append(dt, dd);
    }
    $("where").textContent = `Log entry ${d.document.index}` +
      (d.document.log ? ` in ${d.document.log}` : "") +
      (r.registry_as_of ? `. Issuer registry as of ${fmtTime(r.registry_as_of)}.` : ".");
  }
  screen("result");
  window.scrollTo(0, 0);
}

// --- Wiring ---------------------------------------------------------------------------------

$("scan").onclick = startCamera;
$("stop").onclick = () => { stopCamera(); screen("home"); };
$("again").onclick = () => { screen("home"); startCamera(); };
$("paste-toggle").onclick = () => { show("paste-form", $("paste-form").hidden); $("paste").focus(); };
$("paste-form").onsubmit = (e) => {
  e.preventDefault();
  const text = $("paste").value.trim();
  if (text) check(text);
};
$("photo").onchange = async (e) => {
  const file = e.target.files[0];
  e.target.value = "";
  if (!file) return;
  scanError("");
  scanStatus("Reading the code…");
  try {
    const bmp = await createImageBitmap(file);
    const text = await decode(bmp, bmp.width, bmp.height);
    scanStatus("");
    if (text) check(text);
    else scanError("No QR code found in that photo. Try a sharper, straighter photo with the whole code in view.");
  } catch (err) {
    scanStatus("");
    scanError(`Could not read that image: ${err.message}`);
  }
};

const updateNet = () => show("net", !navigator.onLine);
addEventListener("online", updateNet);
addEventListener("offline", updateNet);
updateNet();

start();
