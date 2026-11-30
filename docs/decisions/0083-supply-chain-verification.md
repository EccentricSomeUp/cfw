<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# ADR 0083: Supply-chain verification — SBOM, security policy, ASVS mapping

- Status: Accepted
- Date: 2026-11-30

## Context

Phase 11 of `docs/roadmap.md` calls for supply-chain and verification
hardening: an SBOM for releases, a documented vulnerability-reporting
channel and supported-version policy, and a mapping of the internal
audit catalog (`docs/security/audit-catalog.md`) to an external,
independently maintained standard so audit coverage can be compared
against industry expectations rather than self-assessed.

The project has exactly one optional runtime dependency: OpenSSL or
LibreSSL for the TLS module (`CFW_ENABLE_TLS`), linked at deploy time
and never vendored. The core library is dependency-free. This makes
the SBOM trivially small but also means the SBOM's main value is
attesting that fact plus pinning the release identity.

## Decision

1. **SBOM**: `scripts/cfw-sbom.sh` emits a CycloneDX 1.5 document for
   the `cfw` library. Output is deterministic — the `metadata.timestamp`
   and `serialNumber` derive from the git commit, never wall-clock —
   so the same tree always produces a byte-identical SBOM. The release
   workflow generates the SBOM in the `release` job and attaches it to
   the GitHub release via `gh release upload`, alongside the existing
   changelog-notes release.

2. **Vulnerability reporting and support window**: `SECURITY.md` at
   the repository root defines the private reporting channel
   (GitHub Security Advisories), response targets, and a supported
   version policy: the latest minor line plus the previous minor line
   for 6 months after a new minor ships. `0.x` releases are
   unsupported.

3. **External standard mapping**: the audit catalog is mapped to
   **OWASP ASVS 5.0.0** (stable release, 2025-05-30), pinned by
   version. `docs/security/standards-mapping.md` records, for each of
   the ten catalog audits, the ASVS 5.0.0 chapters/requirements it
   covers and explicitly marks audits with no ASVS equivalent
   (platform portability) and ASVS chapters that are application-side
   responsibilities the framework supports but does not verify
   (authentication, authorization, file handling). Requirement
   references use the `v5.0.0-N.N.N` format ASVS prescribes.

## Consequences

- Releases now ship a machine-readable SBOM; downstream consumers can
  ingest it without the project adopting a dependency-tracking
  toolchain.
- Security reporters have a defined private channel and support
  expectations; maintainers have a written policy to point at.
- Audit coverage is anchored to a public standard, making gaps
  visible: several ASVS chapters (V6–V10, V17) remain application
  responsibilities, which the mapping states explicitly rather than
  implying the library covers them.
- ASVS is a living standard; the pin to 5.0.0 means the mapping is
  stable until deliberately re-pinned in a future ADR.
