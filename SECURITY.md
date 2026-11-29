# Security policy

domicile gives a VPS a route into a home network, so security reports matter.

## Reporting a vulnerability

Use GitHub's private reporting: <https://github.com/avinash-1707/domicile/security/advisories/new>.
Please do not open a public issue for a vulnerability.

Include the version (`domicile version`), what you did, and what you expected to happen. I aim to reply within a few days and will credit you in the fix unless you prefer otherwise.

## In scope

- Reaching the home LAN, the router or cloud-metadata addresses through an exit
- Using the proxy without a credential, or from a non-loopback address by default
- Impersonating the server or an exit, or reusing a join code
- Reading or leaking secrets from the state directory
- Weaknesses in `install.sh` or the release artifacts

## Supported versions

Only the latest release receives fixes.
