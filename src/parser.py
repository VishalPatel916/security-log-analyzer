import re
import os
from datetime import datetime
from typing import Iterator, Optional
from src.models import LogEntry, LogType
from src.logger import logger

# Regex patterns
APACHE_ACCESS_PATTERN = re.compile(
    r'(?P<ip>\S+) \S+ (?P<username>\S+) \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<url>\S+) \S+" (?P<status>\d{3}) \d+ "[^"]*" "(?P<useragent>[^"]*)"'
)
# Example Apache Error: [Wed Oct 11 14:32:52 2000] [error] [client 127.0.0.1] client denied by server configuration: /export/home/live/ap/htdocs/test
APACHE_ERROR_PATTERN = re.compile(
    r'\[(?P<time>[^\]]+)\] \[(?P<level>[^\]]+)\] (?:\[client (?P<ip>\S+)\] )?(?P<message>.*)'
)
# Example Auth.log / SSH:
# May  9 15:13:01 ubuntu sshd[28593]: Failed password for invalid user admin from 192.168.1.100 port 50462 ssh2
AUTH_LOG_PATTERN = re.compile(
    r'(?P<time>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}) (?P<host>\S+) (?P<service>[^:]+): (?P<message>.*)'
)

def parse_apache_time(time_str: str) -> datetime:
    try:
        # e.g., 10/Oct/2000:13:55:36 -0700
        return datetime.strptime(time_str.split(' ')[0], "%d/%b/%Y:%H:%M:%S")
    except ValueError:
        return datetime.now()
        
def parse_error_time(time_str: str) -> datetime:
    try:
        # e.g., Wed Oct 11 14:32:52 2000 or Wed Oct 11 14:32:52.12345 2000
        time_str = re.sub(r'\.\d+', '', time_str)
        return datetime.strptime(time_str, "%a %b %d %H:%M:%S %Y")
    except ValueError:
        return datetime.now()

def parse_auth_time(time_str: str) -> datetime:
    try:
        # e.g., May  9 15:13:01
        # Add current year as it's not in the log
        dt = datetime.strptime(time_str, "%b %d %H:%M:%S")
        return dt.replace(year=datetime.now().year)
    except ValueError:
        return datetime.now()

def _parse_apache_access(line: str) -> Optional[LogEntry]:
    match = APACHE_ACCESS_PATTERN.match(line)
    if match:
        data = match.groupdict()
        return LogEntry(
            timestamp=parse_apache_time(data['time']),
            raw_message=line,
            log_type=LogType.APACHE_ACCESS,
            ip_address=data['ip'],
            username=data['username'] if data['username'] != '-' else None,
            method=data['method'],
            url=data['url'],
            status=data['status'],
            user_agent=data.get('useragent')
        )
    return None

def _parse_apache_error(line: str) -> Optional[LogEntry]:
    match = APACHE_ERROR_PATTERN.match(line)
    if match:
        data = match.groupdict()
        return LogEntry(
            timestamp=parse_error_time(data['time']),
            raw_message=line,
            log_type=LogType.APACHE_ERROR,
            ip_address=data.get('ip'),
            event_type="error",
            request=data['message']
        )
    return None

def _parse_auth_log(line: str) -> Optional[LogEntry]:
    match = AUTH_LOG_PATTERN.match(line)
    if match:
        data = match.groupdict()
        message = data['message']
        
        # Extract IP and user if present in message
        ip_match = re.search(r'from (?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', message)
        user_match = re.search(r'(?:user|for) (?P<user>\S+)', message)
        
        ip_address = ip_match.group('ip') if ip_match else None
        username = user_match.group('user') if user_match else None
        
        event_type = "auth_event"
        if "Failed password" in message or "authentication failure" in message.lower():
            event_type = "auth_failure"
        elif "Accepted password" in message or "session opened" in message:
            event_type = "auth_success"

        return LogEntry(
            timestamp=parse_auth_time(data['time']),
            raw_message=line,
            log_type=LogType.LINUX_AUTH,
            ip_address=ip_address,
            username=username,
            event_type=event_type,
            request=message
        )
    return None

def guess_log_format(file_path: str) -> str:
    """Read the first few lines to guess the log format."""
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            for _ in range(5):
                line = f.readline()
                if not line:
                    break
                if APACHE_ACCESS_PATTERN.match(line):
                    return "apache_access"
                if APACHE_ERROR_PATTERN.match(line):
                    return "apache_error"
                if AUTH_LOG_PATTERN.match(line):
                    return "auth_log"
    except Exception as e:
        logger.error(f"Failed to guess format for {file_path}: {e}")
    return "unknown"

def parse_log_file(file_path: str, force_format: str = None) -> Iterator[LogEntry]:
    """Generates LogEntry objects by parsing the log file line by line."""
    if not os.path.exists(file_path):
        logger.error(f"Log file not found: {file_path}")
        return

    log_format = force_format or guess_log_format(file_path)
    logger.info(f"Parsing {file_path} with format: {log_format}")
    
    try:
        with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
            for line in f:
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
                    yield entry
    except Exception as e:
        logger.error(f"Error parsing log file {file_path}: {e}")
