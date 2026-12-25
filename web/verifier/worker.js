// Decodes QR codes with the Rust decoder off the main thread, for browsers without
// BarcodeDetector. Receives {id, rgba, width, height}; replies {id, text}.
import init, { scan_rgba } from "./pkg/rl_wasm.js";

const ready = init();
self.onmessage = async (e) => {
  const { id, rgba, width, height } = e.data;
  await ready;
  let text = null;
  try {
    text = scan_rgba(new Uint8Array(rgba), width, height) ?? null;
  } catch { /* unreadable frame */ }
  self.postMessage({ id, text });
};
