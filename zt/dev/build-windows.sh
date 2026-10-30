#!/usr/bin/env bash
# Windows x64 flutter build as in .github/workflows/flutter-build.yml (no signing/packaging).
# One-time setup done by hand: custom engine (rustdesk/engine windows-x64-release.zip) copied into
# C:\flutter\bin\cache\artifacts\engine\windows-x64-release and
# .github/patches/flutter_3.24.4_dropdown_menu_enableFilter.diff applied to C:\flutter.
set -euo pipefail
cd "$(dirname "$0")/../.."
export PATH="/c/Users/rustdesk/AppData/Local/Programs/Python/Python312:/c/Program Files/CMake/bin:/c/flutter/bin:$HOME/.cargo/bin:$PATH"
export VCPKG_ROOT="${VCPKG_ROOT:-C:\vcpkg}"
export LIBCLANG_PATH="${LIBCLANG_PATH:-C:\Program Files\LLVM\bin}"
TC="${RUST_TOOLCHAIN:-1.75}"
export RUSTUP_TOOLCHAIN="$TC"
python build.py --portable --flutter --skip-portable-pack --hwcodec --vram
git checkout -- flutter/pubspec.lock
ls -la flutter/build/windows/x64/runner/Release/rustdesk.exe
