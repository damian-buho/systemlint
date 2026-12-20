#!/bin/sh

# SPDX-FileCopyrightText: 2026 Damián Búho <damian.buho@proton.me>
#
# SPDX-License-Identifier: AGPL-3.0-only

set -eu

# build-binaries.sh — build every binary crate as static musl for one TARGET_OS/TARGET_ARCH cell and pack them into one release archive.

log() { printf '[build-binaries] %s\n' "$*" >&2; }

version="${1:-${M6E_RELEASE_TAG:-${GITHUB_REF_NAME:-}}}"
case "${version}" in
	'' | *['{}']*) version="$(git describe --tags --always --dirty 2>/dev/null || echo dev)" ;; # empty or an unexpanded template placeholder
esac

target_os="${TARGET_OS:-linux}"
target_arch="${TARGET_ARCH:-}"
case "${target_arch}" in
	'')
		case "$(uname -m)" in
			x86_64 | amd64) target_arch=amd64 ;;
			aarch64 | arm64) target_arch=arm64 ;;
			*) target_arch="$(uname -m)" ;;
		esac
		;;
esac

case "${target_os}/${target_arch}" in
	linux/amd64) triple=x86_64-unknown-linux-musl ;;
	linux/arm64) triple=aarch64-unknown-linux-musl ;;
	*)
		log "error: no musl target for ${target_os}/${target_arch}; supported: linux/amd64, linux/arm64"
		exit 2
		;;
esac

log "building systemlint ${version} for ${target_os}/${target_arch} (${triple})"
mkdir -p dist
export SYSTEMLINT_VERSION="${version}"
cc_var="CC_$(printf '%s' "${triple}" | tr '-' '_')"
cc="musl-gcc"
glibc_cc=no
if [ "${triple%%-*}" != "$(uname -m)" ]; then # musl-gcc only targets the host architecture
	cc="${triple%%-*}-linux-musl-gcc"
	if ! command -v "${cc}" >/dev/null 2>&1; then
		cc="${triple%%-*}-linux-gnu-gcc"
		glibc_cc=yes
	fi
fi
if eval "[ -z \"\${${cc_var}:-}\" ]" && command -v "${cc}" >/dev/null 2>&1; then
	log "compiling C for ${triple} with ${cc} (${cc_var})"
	export "${cc_var}=${cc}"
	if [ "${glibc_cc}" = yes ]; then # the GNU cross compiler carries glibc headers while the target links musl
		log "no musl cross compiler for ${triple}; forcing the glibc compat header"
		cflags_var="CFLAGS_$(printf '%s' "${triple}" | tr '-' '_')"
		eval "cflags=\${${cflags_var}:-}"
		export "${cflags_var}=${cflags:+${cflags} }-include $(pwd)/.scripts/musl-compat.h"
	fi
fi

cargo build --release --locked --quiet --workspace --target "${triple}"

stage="target/${triple}/stage"
rm -rf "${stage}"
mkdir -p "${stage}/bin" "${stage}/lib/systemlint/plugins" "${stage}/share/systemlint"
cp "target/${triple}/release/systemlint" "${stage}/bin/"
for main in crates/systemlint-*/src/main.rs; do
	crate="${main#crates/}"
	cp "target/${triple}/release/${crate%%/*}" "${stage}/lib/systemlint/plugins/"
done
cp -R collectors rulesets "${stage}/share/systemlint/"
tarball="$(TARGET_OS="${target_os}" TARGET_ARCH="${target_arch}" .makefile/core/scripts/asset-name.sh dist/systemlint).tar.gz"
epoch="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || echo 0)}"
log "packing ${stage} -> ${tarball} (mtime ${epoch})"
tar --create --directory "${stage}" --sort=name --owner=0 --group=0 --numeric-owner --mtime="@${epoch}" --mode='u=rwX,go=rX' bin lib share | gzip --no-name --best > "${tarball}"
# A loose executable left in dist/ shadows this archive when artifact-executable.sh resolves it; keep it in step
suffix="${tarball#dist/systemlint}"
suffix="${suffix%.tar.gz}"
for built in "${stage}/bin/"* "${stage}/lib/systemlint/plugins/"*; do
	loose="dist/$(basename "${built}")${suffix}"
	if [ -e "${loose}" ]; then
		log "refreshing the loose executable ${loose}"
		install --mode=0755 "${built}" "${loose}"
	fi
done
printf '%s\n' "${tarball}"
