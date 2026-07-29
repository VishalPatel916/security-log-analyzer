import os
import time
from typing import Callable, Iterator
from src.logger import logger
from src.parser import guess_log_format, _parse_apache_access, _parse_apache_error, _parse_auth_log
from src.models import LogEntry

def tail_file(file_path: str, follow: bool = True) -> Iterator[str]:
    """
    Generator that yields new lines added to a file (like `tail -f`).
    """
    try:
        with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
            # Go to the end of the file
            f.seek(0, os.SEEK_END)
            while True:
                line = f.readline()
                if not line:
                    if not follow:
                        break
                    time.sleep(0.5)
                    continue
                yield line
    except KeyboardInterrupt:
        logger.info("Live monitoring stopped by user.")
    except Exception as e:
        logger.error(f"Error monitoring file {file_path}: {e}")

def monitor_logs(file_path: str, callback: Callable[[LogEntry], None]):
    """
    Tails a log file and applies the given callback to parsed LogEntry objects.
    """
    log_format = guess_log_format(file_path)
    logger.info(f"Starting live monitoring of {file_path} (Format: {log_format})")
    print(f"Monitoring {file_path} for new events... (Press Ctrl+C to stop)")
    
    for line in tail_file(file_path):
        line = line.strip()
        if not line:
            continue
            
        entry = None
        if log_format == "apache_access":
            entry = _parse_apache_access(line)
        elif log_format == "apache_error":
            entry = _parse_apache_error(line)
        elif log_format == "auth_log":
            entry = _parse_auth_log(line)
            
        if entry:
            callback(entry)
