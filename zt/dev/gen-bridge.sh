#!/usr/bin/env bash
# Regenerate flutter_rust_bridge files exactly as .github/workflows/bridge.yml does.
# Prereqs: cargo install cargo-expand --version 1.0.95 --locked
#          cargo install flutter_rust_bridge_codegen --version 1.80.1 --features uuid --locked
set -euo pipefail
cd "$(dirname "$0")/../.."
export PATH="/c/flutter/bin:$HOME/.cargo/bin:$PATH"
(cd flutter && flutter pub get)
flutter_rust_bridge_codegen --rust-input ./src/flutter_ffi.rs --dart-output ./flutter/lib/generated_bridge.dart --c-output ./flutter/macos/Runner/bridge_generated.h
cp ./flutter/macos/Runner/bridge_generated.h ./flutter/ios/Runner/bridge_generated.h
# flutter pub get can rewrite the tracked lockfile; drop that side effect
git checkout -- flutter/pubspec.lock
