#!/bin/sh
# Builds the web verifier into web/verifier (run from anywhere):
#   pkg/   the Rust verifier compiled to WebAssembly, with its JavaScript glue
#   data/  trust policy, registry snapshot and schemas; the demo set if none is there yet
#
# Needs: rustup target add wasm32-unknown-unknown, and the wasm-bindgen CLI at the same version
# as the wasm-bindgen crate in Cargo.lock (cargo install wasm-bindgen-cli --version X, or a
# release binary; set WASM_BINDGEN to its path if it is not on PATH).
# Serve the folder over https (or http://localhost): the camera and offline mode need it.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
cd "$root"
cargo build -p rl-wasm --target wasm32-unknown-unknown --release
"${WASM_BINDGEN:-wasm-bindgen}" --target web --no-typescript --out-dir "$here/pkg" \
  target/wasm32-unknown-unknown/release/rl_wasm.wasm
if [ ! -f "$here/data/trust.toml" ]; then
  echo "no data/: installing the demo trust policy and registry (testing only)"
  cargo run -q -p rl-cli -- demo "$here/data"
fi
ls -l "$here/pkg"
