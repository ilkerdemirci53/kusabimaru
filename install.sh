#!/usr/bin/env bash
# Installs the latest kusabi release to /usr/local/bin after verifying its
# SHA-256 checksum. Set KUSABI_VERSION=vX.Y.Z to pin a version.
set -euo pipefail

REPO="ilkerdemirci53/kusabimaru"
BINARY="kusabi"
INSTALL_DIR="/usr/local/bin"

# The whole script lives in main() so a truncated download never runs a
# partial script.
main() {
	local cmd
	for cmd in curl tar sha256sum uname mktemp install awk; do
		command -v "$cmd" >/dev/null 2>&1 || fail "required command not found: $cmd"
	done

	[ "$(uname -s)" = "Linux" ] || fail "kusabi only supports Linux"

	local arch
	case "$(uname -m)" in
		x86_64 | amd64) arch="amd64" ;;
		aarch64 | arm64) arch="arm64" ;;
		*) fail "unsupported architecture: $(uname -m)" ;;
	esac

	local tag="${KUSABI_VERSION:-}"
	if [ -z "$tag" ]; then
		tag="$(latest_tag)"
	fi
	[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || fail "invalid release tag: $tag"

	local version="${tag#v}"
	local archive="${BINARY}_${version}_linux_${arch}.tar.gz"
	local base="https://github.com/${REPO}/releases/download/${tag}"

	tmp="$(mktemp -d)"
	trap 'rm -rf -- "$tmp"' EXIT

	log "Downloading ${BINARY} ${tag} (linux/${arch})"
	fetch "${base}/${archive}" "${tmp}/${archive}"
	fetch "${base}/checksums.txt" "${tmp}/checksums.txt"

	local expected
	expected="$(awk -v f="$archive" '$2 == f { print $1 }' "${tmp}/checksums.txt")"
	[[ "$expected" =~ ^[0-9a-f]{64}$ ]] || fail "no valid checksum for ${archive} in checksums.txt"
	(cd "$tmp" && printf '%s  %s\n' "$expected" "$archive" | sha256sum --check --strict --quiet -) ||
		fail "checksum verification failed for ${archive}; nothing was installed"
	log "Checksum verified"

	mkdir "${tmp}/extract"
	tar -xzf "${tmp}/${archive}" -C "${tmp}/extract" --no-same-owner --no-same-permissions "$BINARY"
	local bin="${tmp}/extract/${BINARY}"
	if [ ! -f "$bin" ] || [ -L "$bin" ]; then
		fail "archive does not contain a regular ${BINARY} binary"
	fi

	local sudo=""
	if [ "$(id -u)" -ne 0 ]; then
		command -v sudo >/dev/null 2>&1 || fail "run as root or install sudo to write to ${INSTALL_DIR}"
		sudo="sudo"
	fi
	$sudo install -d -m 0755 "$INSTALL_DIR"
	$sudo install -m 0755 "$bin" "${INSTALL_DIR}/${BINARY}"

	log "Installed ${INSTALL_DIR}/${BINARY}"
	"${INSTALL_DIR}/${BINARY}" version
	# Nothing is enabled automatically; setup asks first.
	printf '%s\n' "Run 'sudo kusabi setup' to enable daily checks and notifications."
}

fetch() {
	curl --proto '=https' --proto-redir '=https' --tlsv1.2 --fail --silent --show-error --location \
		--retry 3 --connect-timeout 15 --max-time 300 --output "$2" "$1" ||
		fail "download failed: $1"
}

latest_tag() {
	local url
	url="$(curl --proto '=https' --proto-redir '=https' --tlsv1.2 --fail --silent --show-error --location \
		--retry 3 --connect-timeout 15 --max-time 60 --output /dev/null --write-out '%{url_effective}' \
		"https://github.com/${REPO}/releases/latest")" || fail "could not determine the latest release"
	printf '%s\n' "${url##*/}"
}

log() {
	printf 'kusabi-install: %s\n' "$*"
}

fail() {
	printf 'kusabi-install: error: %s\n' "$*" >&2
	exit 1
}

tmp=""
main "$@"
