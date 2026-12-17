# Security and responsible disclosure

This repository documents an authorized local security-monitoring laboratory. Do not run authentication simulations against systems or accounts you do not own or administer.

## Sensitive data

Do not commit:
- Raw Windows Security event logs (`.evtx`) or unredacted exports.
- Real usernames, emails, hostnames, internal IP addresses, or private filesystem paths unless explicitly cleared.
- Credentials, plaintext passwords, auth tokens, SSH keys, `.env` files or browser session artifacts.
- Unreviewed screenshots or recordings from real organizations.

If a sensitive value is accidentally published, remove it, **rotate the affected credential immediately**, and clean Git history with appropriate tools; deletion from the latest commit alone is not sufficient.

## Security issues

Use GitHub's private vulnerability reporting if available, or contact the repository maintainer through an appropriate non-public channel. Avoid including secrets in public issues.

## Limitations

All scripts and queries are provided for education. The included detection must be tuned and validated before production deployment.
