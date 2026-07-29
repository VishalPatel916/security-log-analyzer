# Architecture Overview

The Security Log Analyzer is structured using modular, SOLID principles to ensure scalability and maintainability.

## Core Components

1.  **Parser (`src/parser.py`)**: 
    Uses regular expressions to extract structured data (`LogEntry`) from raw text logs. Utilizes Python generators (`yield`) to prevent memory exhaustion when processing gigabyte-sized log files.
2.  **Detection Engine (`src/detector.py`)**:
    Stateful engine that tracks requests per IP over time (e.g., for brute force or port scans) and stateless regex matching for payloads (SQLi, XSS).
3.  **Models (`src/models.py`)**:
    Data classes representing `LogEntry`, `Alert`, and `AttackType`.
4.  **Reporter (`src/reporter.py`)**:
    Exports detected alerts into multiple formats (CSV, JSON, TXT, HTML) into the `reports/` directory.
5.  **CLI (`src/cli.py`, `src/main.py`)**:
    Command-line interface using `argparse` and `rich` for formatting.
6.  **Dashboard (`src/dashboard.py`)**:
    Flask-based web interface providing visual insights via Chart.js.
7.  **Monitor (`src/monitor.py`)**:
    Implements a file-tailing generator that yields new log lines as they are appended to the file.

## Data Flow
`Log File` -> `Parser (Generators)` -> `LogEntry` -> `Detector` -> `Alerts` -> `Reporter / Dashboard`
