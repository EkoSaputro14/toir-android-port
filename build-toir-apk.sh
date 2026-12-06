#!/usr/bin/env bash
# Build script for Tales of Innocence R Android APK (requires Android NDK + JDK 17 on PC/CI).
set -euo pipefail

TOIR_DIR="$(cd "$(dirname "$0")" && pwd)"
VITART_DIR="${VITART_DIR:-$TOIR_DIR/../vitart-ref}"

# 1. Inject hle_toir.cpp into vitart runtime
cp "$TOIR_DIR/hle_toir.cpp" "$VITART_DIR/runtime/vitart/hle_toir.cpp"

# 2. Build libvitart.so and libvkshim.so using Android NDK
cd "$VITART_DIR"
bash scripts/build-android-runtime.sh
bash scripts/build-android-vkshim.sh

# 3. Stage jniLibs/arm64-v8a (libvt_toi.so + libvitart.so + libvkshim.so)
JNI_DIR="$VITART_DIR/android/app/src/main/jniLibs/arm64-v8a"
mkdir -p "$JNI_DIR"
cp "$TOIR_DIR/libvt_toi.so" "$JNI_DIR/libvt_toi.so"
cp "$VITART_DIR/build/lib/libvitart.so" "$JNI_DIR/libvitart.so"
cp "$VITART_DIR/build/lib/libvkshim.so" "$JNI_DIR/libvkshim.so"

# 4. Build Release APK
cd "$VITART_DIR/android"
./gradlew assembleRelease

echo "APK ready at: $VITART_DIR/android/app/build/outputs/apk/release/"
