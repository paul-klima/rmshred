# Security policy

## Supported versions

Only the latest release receives security fixes.

## Reporting a vulnerability

Please report vulnerabilities privately via
[GitHub private vulnerability reporting](https://github.com/paul-klima/rmshred/security/advisories/new),
not in public issues. You will get an answer within a week.

## Verifying release artifacts

Every release ships a `SHA256SUMS` file, a CycloneDX SBOM (`*.cdx.json`)
and a build provenance attestation for every asset. Verify an asset with:

```sh
gh attestation verify <file> --repo paul-klima/rmshred
```
