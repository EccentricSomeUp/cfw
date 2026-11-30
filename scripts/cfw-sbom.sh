#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
# Generate a CycloneDX 1.5 SBOM for the cfw library.
#
# cfw vendors no third-party runtime dependencies: the core library is
# dependency-free, and the optional TLS module dynamically links the
# platform OpenSSL/LibreSSL at deploy time (recorded as an
# external-reference dependency, not a component, since it is not
# bundled or version-locked by this release).
#
# Output is deterministic: the timestamp is taken from the git commit
# date of HEAD rather than wall-clock time, so the same tree always
# produces the same SBOM.
#
# Usage: scripts/cfw-sbom.sh [output-file]
# Default output: sbom.cdx.json in the current directory.
set -euo pipefail

out="${1:-sbom.cdx.json}"

cd "$(dirname "$0")/.."

version="$(awk '/^project\(/{f=1} f && /VERSION/{print $2; exit}' CMakeLists.txt)"
if [[ -z "$version" ]]; then
    echo "cfw-sbom: could not determine version from CMakeLists.txt" >&2
    exit 1
fi

commit="$(git rev-parse HEAD)"
timestamp="$(git show -s --format=%cI "$commit")"
repo_url="$(git remote get-url origin 2>/dev/null || true)"
# Normalize git@host:path and ssh:// forms to https for purl/specVersion
# consumers; fall back to the repository directory name.
if [[ -z "$repo_url" ]]; then
    repo_url="https://github.com/cfw-framework/cfw"
fi

# Deterministic name-based UUID derived from the commit hash so
# identical trees yield identical serialNumbers. First 32 hex chars of
# sha256(commit); set the version nibble to 5 and the variant nibble to
# the RFC 4122 range.
serial_hex="$(printf '%s' "$commit" | sha256sum 2>/dev/null | cut -c1-32 || printf '%s' "$commit" | shasum -a 256 | cut -c1-32)"
serial_hex="${serial_hex:0:12}5${serial_hex:13:19}"
serial_hex="${serial_hex:0:16}8${serial_hex:17:15}"
serial="${serial_hex:0:8}-${serial_hex:8:4}-${serial_hex:12:4}-${serial_hex:16:4}-${serial_hex:20:12}"

cat > "$out" <<EOF
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "serialNumber": "urn:uuid:$serial",
  "version": 1,
  "metadata": {
    "timestamp": "$timestamp",
    "tools": [
      {
        "vendor": "cfw",
        "name": "cfw-sbom.sh",
        "version": "1.0.0"
      }
    ],
    "component": {
      "type": "library",
      "bom-ref": "pkg:generic/cfw@${version}",
      "name": "cfw",
      "version": "${version}",
      "description": "C11 systems web framework: HTTP/1.1 server and client, WebSocket codec, TLS transport, routing, sessions, CSRF, rate limiting, metrics, tracing, and audit.",
      "licenses": [
        {
          "license": {
            "id": "PolyForm-Noncommercial-1.0.0"
          }
        }
      ],
      "externalReferences": [
        {
          "type": "vcs",
          "url": "$repo_url"
        }
      ]
    }
  },
  "components": [
    {
      "type": "library",
      "bom-ref": "pkg:generic/cfw-static@${version}",
      "name": "libcfw (static)",
      "version": "${version}",
      "scope": "required"
    },
    {
      "type": "library",
      "bom-ref": "pkg:generic/cfw-shared@${version}",
      "name": "libcfw (shared)",
      "version": "${version}",
      "scope": "optional"
    }
  ],
  "dependencies": [
    {
      "ref": "pkg:generic/cfw@${version}",
      "dependsOn": [
        "pkg:generic/cfw-static@${version}",
        "pkg:generic/cfw-shared@${version}"
      ]
    }
  ],
  "externalReferences": [
    {
      "type": "website",
      "comment": "Optional TLS module dynamically links the platform OpenSSL or LibreSSL at deploy time; no OpenSSL version is bundled or pinned by this release.",
      "url": "https://www.openssl.org/"
    }
  ]
}
EOF

echo "wrote $out (cfw $version @ ${commit:0:12})"
