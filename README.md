# Security Log Analyzer

A comprehensive, production-quality Security Log Analyzer capable of parsing various log formats, detecting security threats based on MITRE ATT&CK patterns, outputting reports, providing a robust CLI, and visualizing data through a Dark-Themed Flask Dashboard.

## Features

*   **Log Parsing:** Parses Apache Access, Apache Error, and Linux Auth (SSH) logs efficiently using generators (low memory footprint).
*   **Threat Detection Engine:** Detects Brute Force attacks, Port Scans, Directory Traversal, SQL Injection, XSS, Credential Stuffing, and more.
*   **MITRE ATT&CK Mapping:** All detections are mapped to MITRE ATT&CK techniques.
*   **Live Monitoring:** Tail-like monitoring (`--monitor`) for real-time alerts.
*   **Reporting:** Export alerts to CSV, JSON, TXT, and HTML.
*   **Flask Dashboard:** Interactive web UI with Chart.js to visualize statistics, timelines, and top attacking IPs.
*   **Geolocation Integration:** Resolves attacker IP addresses to locations using a public API.
*   **Robust CLI:** Built with `argparse` and `rich` for a colorful terminal experience.

## Architecture

Please see [docs/Architecture.md](docs/Architecture.md) for a detailed breakdown of the system architecture.

## Installation

1.  Clone the repository.
2.  Install requirements:
    ```bash
    pip install -r requirements.txt
    ```
3.  Generate sample logs (Optional):
    ```bash
    python src/generate_logs.py
    ```

## Example Commands

**Analyze a log file (CLI output):**
```bash
python src/main.py sample_logs/auth.log
```

**Analyze and export reports (CSV, JSON, HTML):**
```bash
python src/main.py sample_logs/access.log --csv --json --html
```

**Live Monitoring (Tail mode):**
```bash
python src/main.py sample_logs/auth.log --monitor
```

**Start the Flask Dashboard:**
```bash
python src/main.py --dashboard
```
Then visit `http://127.0.0.1:5000`

## Docker

Build and run using Docker Compose:
```bash
docker-compose up --build
```
The dashboard will be available at port 5000.

## Documentation

*   [Architecture](docs/Architecture.md)
*   [Threat Model](docs/ThreatModel.md)
*   [Detection Logic](docs/DetectionLogic.md)
*   [MITRE ATT&CK Mapping](docs/MITRE.md)

## Future Improvements

*   Integration with ELK or Splunk.
*   More advanced machine learning based anomaly detection.
*   WebSocket implementation for real-time dashboard updates without reloading.
*   Database integration (PostgreSQL) for persistent alert storage.
