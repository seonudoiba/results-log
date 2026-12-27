// Results Log web verifier: scans a QR code (or reads a PDF) and checks it offline with the
// Rust verifier compiled to WebAssembly. Data files (trust policy, registry snapshot, schemas)
// are fetched once and cached by the service worker, so the app works without a network
// afterwards. When online, it then asks the log whether the document was since corrected or
// withdrawn: only the document's log entry number is sent, and the answer is checked here.

import init, { Verifier, is_results_log_code } from "./pkg/rl_wasm.js";

// The PDF reader is its own WebAssembly module, about as large as the verifier: it is fetched
// only the first time someone opens a PDF (then the service worker keeps it for offline use).
let pdfReader = null;
function loadPdfReader() {
  pdfReader ??= import("./pkg-pdf/rl_wasm_pdf.js")
    .then(async (m) => { await m.default(); return m; })
    .catch((e) => { pdfReader = null; throw new Error(`could not load the PDF reader: ${e.message || e}`); });
  return pdfReader;
}

const $ = (id) => document.getElementById(id);
const show = (id, on = true) => { $(id).hidden = !on; };
const screens = ["loading", "setup-error", "home", "camera", "result"];
const screen = (name) => screens.forEach((s) => show(s, s === name));

let verifier = null;
let stream = null;
let scanning = false;
let detector = null;
// Increases with every check, so a slow online answer for an earlier one is ignored.
let checkId = 0;
// Relative online URLs in the trust policy are relative to the data folder it came from.
const dataBase = new URL("data/", location.href);
const ONLINE_KEY = "rl-online-checks";
const onlineEnabled = () => localStorage.getItem(ONLINE_KEY) !== "off";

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
    scanError("This browser cannot use the camera here. Use “Photo or PDF” instead (the camera needs an https:// address).");
    return;
  }
  try {
    stream = await navigator.mediaDevices.getUserMedia({
      video: { facingMode: "environment", width: { ideal: 1920 }, height: { ideal: 1080 } },
      audio: false,
    });
  } catch (e) {
    scanError(`Camera not available: ${e.message}. You can use “Photo or PDF” instead.`);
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

const GOOD = new Set(["valid", "valid_offline"]);

// pdf: what the PDF reader found about the file the code came from ({intact, original_sha256}).
async function check(text, pdf = null) {
  const id = ++checkId;
  const now = () => Date.now() / 1000;
  let report = JSON.parse(verifier.verify_document(text, now(), pdf?.intact, pdf?.original_sha256, null, null));
  const url = report.status !== "invalid" && onlineEnabled() && navigator.onLine
    ? verifier.online_url(text)
    : null;
  render(report, url ? "Checking online for later corrections or withdrawal…" : "");
  if (!url) {
    buzz(report);
    return;
  }
  let answer = null;
  let error = null;
  try {
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), 15000);
    const r = await fetch(new URL(url, dataBase), { cache: "no-store", signal: ctl.signal });
    clearTimeout(timer);
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    answer = await r.text();
  } catch (e) {
    error = e.name === "AbortError" ? "no answer within 15 seconds" : String(e.message || e);
  }
  if (id !== checkId) return;
  report = JSON.parse(verifier.verify_document(text, now(), pdf?.intact, pdf?.original_sha256, answer, error));
  render(report, "");
  buzz(report);
}

function buzz(report) {
  if (navigator.vibrate) navigator.vibrate(GOOD.has(report.status) ? 60 : [60, 60, 60]);
}

function render(r, onlineNote) {
  $("verdict").className = `verdict ${r.status}`;
  $("headline").textContent = r.headline;
  $("message").textContent = r.message;
  $("online-status").textContent = onlineNote;
  show("online-status", !!onlineNote);
  const later = r.online?.supersessions ?? [];
  show("later", later.length > 0);
  const ul = $("later-list");
  ul.replaceChildren();
  for (const s of later) {
    const li = document.createElement("li");
    const what = s.kind === "withdrawal" ? "Withdrawn" : "Corrected";
    const why = s.reason ? ` (${s.reason})` : "";
    const check = s.check === "verified" ? "" : " (not verified)";
    li.textContent = `${what}${why} on ${s.issued_at_text}: log entry ${s.index}${check}`;
    ul.append(li);
  }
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
    const pdfNote = r.pdf === "matches" ? " The PDF file is the one the issuer logged." : "";
    $("where").textContent = `Log entry ${d.document.index}` +
      (d.document.log ? ` in ${d.document.log}` : "") +
      (r.online && !r.online.error && r.online.as_of ? `. Checked online as of ${fmtTime(r.online.as_of)}` : "") +
      (r.registry_as_of ? `. Issuer registry as of ${fmtTime(r.registry_as_of)}.` : ".") + pdfNote;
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
  if (file.type === "application/pdf" || /\.pdf$/i.test(file.name)) {
    try {
      const [bytes, { read_pdf }] = await Promise.all([
        file.arrayBuffer().then((b) => new Uint8Array(b)),
        loadPdfReader(),
      ]);
      const found = read_pdf(bytes);
      const pdf = { intact: found.intact, original_sha256: found.original_sha256 };
      const text = found.code;
      found.free();
      scanStatus("");
      check(text, pdf);
    } catch (err) {
      scanStatus("");
      scanError(String(err.message || err));
    }
    return;
  }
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

$("online-checks").checked = onlineEnabled();
$("online-checks").onchange = (e) => localStorage.setItem(ONLINE_KEY, e.target.checked ? "on" : "off");

const updateNet = () => show("net", !navigator.onLine);
addEventListener("online", updateNet);
addEventListener("offline", updateNet);
updateNet();

start();
