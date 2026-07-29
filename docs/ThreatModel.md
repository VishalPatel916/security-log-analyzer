# Threat Model

This document outlines the threats this application is designed to detect and the threats against the application itself.

## Detected Threats

*   **Credential Stuffing / Brute Force**: Repeated failed logins (SSH or web).
*   **Active Scanning (Port / Vulnerability)**: Unusually high numbers of 404s or 400-level HTTP errors.
*   **Web Exploits (SQLi, XSS, Path Traversal)**: Malicious payloads in URLs.
*   **Suspicious Tooling**: User-Agents associated with hacking tools (Nmap, Nikto, sqlmap).

## Threats to the Analyzer (Self-Protection)

*   **Log Injection**: Malformed logs could crash the parser. Mitigated by robust exception handling and fallback regex matches.
*   **Memory Exhaustion**: Extremely large log files could cause OOM errors. Mitigated by reading files iteratively using generators rather than loading them into memory.
*   **Dashboard Security**: The Flask dashboard currently runs locally. In a production environment, it should be placed behind a reverse proxy (Nginx) with authentication to prevent unauthorized viewing of security alerts.
