# Security

Please report vulnerabilities privately: use **Report a vulnerability** on this repository's Security tab (GitHub
private vulnerability reporting), or email contact@vall.fyi with "guard-node security" in the subject. Don't open a
public issue. We acknowledge reports within 3 working days and tell you when a fix is released.

In scope: the node binary, the container image, the install scripts and the release signing/verification. Only the
latest release is supported; nodes update themselves to the version Guard advertises.

Release integrity: `SHA256SUMS` is signed with the minisign key in `minisign.pub` (also compiled into the binary);
binaries and images carry GitHub build provenance and the image a cosign keyless signature. A signature that doesn't
verify is a reason to stop and tell us.
