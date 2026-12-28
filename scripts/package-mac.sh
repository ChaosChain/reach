#!/bin/zsh
# Builds, signs and packages Reach for Apple silicon Macs. Publishes nothing.
#   IDENTITY="Developer ID Application: …" PROFILE=notary-profile scripts/package-mac.sh
# Without IDENTITY it makes an unsigned package for testing.
set -euo pipefail
cd "${0:A:h}/.."
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
out=dist/reach-$version-macos-arm64
[[ -e $out || -e $out.zip ]] && { print -u2 "$out already exists. Move it first."; exit 1 }
cargo +1.97.1 test --locked
# The compiler writes source paths into the program. Keep this computer's out.
export RUSTFLAGS="--remap-path-prefix=$HOME/.cargo=cargo --remap-path-prefix=$HOME/.rustup=rustup --remap-path-prefix=$PWD=reach"
cargo +1.97.1 build --release --locked --target aarch64-apple-darwin
if grep -aq -- "$HOME" target/aarch64-apple-darwin/release/reach; then
  print -u2 "The program still contains paths from this computer."; exit 1
fi
mkdir -p $out
cp target/aarch64-apple-darwin/release/reach LICENSE README.md assets/GeistMono-OFL.txt $out/
if [[ -n ${IDENTITY:-} ]]; then
  codesign --force --options runtime --timestamp --sign "$IDENTITY" $out/reach
  codesign --verify --strict --verbose=2 $out/reach
fi
# Leave out Mac file attributes, which would unzip as extra ._ files elsewhere.
ditto -c -k --norsrc --noextattr --noacl --keepParent $out $out.zip
if [[ -n ${IDENTITY:-} && -n ${PROFILE:-} ]]; then
  xcrun notarytool submit $out.zip --keychain-profile "$PROFILE" --wait
fi
(cd dist && shasum -a 256 reach-$version-macos-arm64.zip | tee reach-$version-macos-arm64.zip.sha256)
