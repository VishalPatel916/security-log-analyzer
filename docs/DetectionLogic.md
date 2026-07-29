# Detection Logic

## Stateful Detections (Threshold-based)
These detections track events over a sliding time window. Old events are evicted automatically.

*   **Brute Force**: N failed authentications within M minutes. (Default: 5 within 5m).
*   **Port Scanning / HTTP Errors**: N 400-level HTTP responses within M minutes. (Default: 20 within 1m).
*   **404 Enumeration**: N HTTP 404 responses within M minutes. (Default: 15 within 2m).

## Stateless Detections (Signature-based)
These detections are triggered by a single log line matching a specific pattern.

*   **SQL Injection**: Matches keywords like `UNION SELECT`, `OR 1=1`, `WAITFOR DELAY`.
*   **XSS**: Matches tags like `<script>`, `onerror=`, `javascript:`.
*   **Directory Traversal**: Matches `../`, `%2e%2e`, `/etc/passwd`.
*   **Suspicious User Agent**: Matches known scanners (nmap, masscan, curl).

The engine implements alert suppression to prevent flood logs if the same attacker repeatedly triggers the same stateless alert within a short time frame.
