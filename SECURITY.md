# Security policy

Lumen IDS is a student research project, not a production security product. Please read the limitations
in the README before running it on a real network.

## Reporting a vulnerability

Please do **not** open a public issue for a security problem. Use GitHub's private reporting instead:
**Security** tab of this repository, then **Report a vulnerability**. Include the version or commit, what
you found, and how to reproduce it. I will reply as soon as I can; this is a one-person project, so a fix
may take some time.

## Supported versions

Only the latest release on the `main` branch receives fixes.

## Things to know before you deploy

- **The dashboard has no login.** It is meant to listen on the sensor itself (`127.0.0.1`, the default) and
  be reached through an SSH tunnel. The Docker demo publishes it on `127.0.0.1` only. Do not expose it to a
  network.
- **The model file is a Python pickle** (`joblib`). Loading a pickle can run code, so only load model files
  from this repository or ones you trained yourself.
- **Lumen IDS only detects; it does not block traffic.** It misses web attacks, some brute-force tools and
  UDP-based attacks, and it raises false alarms on networks whose normal traffic differs from its training
  data (see docs/results.md).
