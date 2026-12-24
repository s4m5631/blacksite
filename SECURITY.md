# Security policy

BLACKSITE is a security tool, so reports about its own security are welcome.

## Reporting a vulnerability
Please do **not** open a public issue. Use GitHub's "Report a vulnerability" (private security advisory) on this
repository, or contact the maintainer directly. Include steps to reproduce and the version (`v0.1.0`).
This is a student-maintained project: expect an acknowledgement within about a week, not an enterprise SLA.

## Supported versions
Only the latest release receives fixes.

## Scope-enforcement bugs count as security bugs
Anything that lets an operation reach a target that is not registered in the workspace scope (including parsing
tricks, bypass of the emergency stop, or a cross-user data leak) is a vulnerability. See
`docs/KNOWN_LIMITATIONS.md` for what is already known.

## Intended use
Only use BLACKSITE against systems you own or have written permission to test. The authors accept no
responsibility for misuse.
