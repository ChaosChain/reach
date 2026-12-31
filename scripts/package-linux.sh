#!/usr/bin/env bash
# Builds Reach for Linux, on a Mac or on Linux. Publishes nothing.
#   rustup target add --toolchain 1.97.1 x86_64-unknown-linux-musl aarch64-unknown-linux-musl
# The programs carry their own C library, so they run on any Linux of that kind.
set -euo pipefail
cd "$(dirname "$0")/.."
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi; }
target_dir=${CARGO_TARGET_DIR:-target}
# The compiler writes source paths into the program. Keep this computer's out.
export RUSTFLAGS="--remap-path-prefix=$HOME/.cargo=cargo --remap-path-prefix=$HOME/.rustup=rustup --remap-path-prefix=$PWD=reach -Clinker=rust-lld -Clinker-flavor=ld.lld -Clink-self-contained=yes"
for kind in x86_64 arm64; do
  target=${kind/arm64/aarch64}-unknown-linux-musl
  name=reach-$version-linux-$kind
  [[ ! -e dist/$name && ! -e dist/$name.tar.gz ]] || { echo "dist/$name already exists. Move it first." >&2; exit 1; }
  cargo +1.97.1 build --release --locked --target "$target"
  if grep -aqF -- "$HOME" "$target_dir/$target/release/reach"; then
    echo "The program still contains paths from this computer." >&2
    exit 1
  fi
  mkdir -p "dist/$name"
  cp "$target_dir/$target/release/reach" LICENSE README.md assets/GeistMono-OFL.txt "dist/$name/"
  # Leave out Mac file attributes, and the name of the account that built it.
  if tar --version | grep -q bsdtar; then
    plain=(--no-xattrs --uid 0 --gid 0 --uname root --gname root)
  else
    plain=(--owner=root:0 --group=root:0)
  fi
  COPYFILE_DISABLE=1 tar "${plain[@]}" -czf "dist/$name.tar.gz" -C dist "$name"
  (cd dist && sha256 "$name.tar.gz" | tee "$name.tar.gz.sha256")
done
