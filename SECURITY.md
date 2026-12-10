# Security policy

## What oddnet is

`oddnet` is an offline, defensive tool. It reads a capture file, parses it and
prints findings. It opens no sockets, sends no packets and writes only the
report paths you name.

It is not a sandbox. Do not run it as root. Treat every capture as untrusted
input: the parsers are small and tested, but a malformed packet could still
crash the process.

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | yes |

## Reporting a vulnerability

Open a private security advisory on GitHub:

https://github.com/noahv10fox-byte/oddnet/security/advisories/new

Include the version, the command, and a small capture or byte sequence that
reproduces the problem. Do not open a public issue for a memory error, a hang
or a crash caused by a crafted packet.

You should get an answer within 7 days. Please give 30 days before public
disclosure.

## Scope

In scope:

- Crashes, hangs or excessive memory use caused by a crafted capture.
- A finding that leaks a secret into a report (for example a password or a
  token).
- Path traversal or code execution through a capture file or a baseline file.

Out of scope:

- Missed detections. Findings are heuristics, not a guarantee.
- Anything that needs the tool to run as administrator or to open a socket.
- Attacks on the host outside the parsing code.
