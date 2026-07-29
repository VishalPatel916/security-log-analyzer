import pytest
from datetime import datetime
from src.models import LogEntry, LogType
from src.detector import DetectionEngine
from src.config import settings

def test_brute_force_detection():
    detector = DetectionEngine()
    settings.failed_login_threshold = 3
    
    # Simulate 3 failures
    for i in range(3):
        entry = LogEntry(
            timestamp=datetime.now(),
            raw_message="fake",
            log_type=LogType.LINUX_AUTH,
            ip_address="1.1.1.1",
            event_type="auth_failure"
        )
        alerts = detector.process_entry(entry)
        
        if i < 2:
            assert len(alerts) == 0
        else:
            assert len(alerts) == 1
            assert alerts[0].attack_type.name == "Brute Force"

def test_sqli_detection():
    detector = DetectionEngine()
    entry = LogEntry(
        timestamp=datetime.now(),
        raw_message="fake",
        log_type=LogType.APACHE_ACCESS,
        ip_address="2.2.2.2",
        url="/login?user=' UNION SELECT * FROM users--"
    )
    alerts = detector.process_entry(entry)
    assert len(alerts) == 1
    assert alerts[0].attack_type.name == "SQL Injection"

def test_xss_detection():
    detector = DetectionEngine()
    entry = LogEntry(
        timestamp=datetime.now(),
        raw_message="fake",
        log_type=LogType.APACHE_ACCESS,
        ip_address="3.3.3.3",
        url="/?search=<script>alert(1)</script>"
    )
    alerts = detector.process_entry(entry)
    assert len(alerts) == 1
    assert alerts[0].attack_type.name == "Cross-Site Scripting (XSS)"

def test_directory_traversal():
    detector = DetectionEngine()
    entry = LogEntry(
        timestamp=datetime.now(),
        raw_message="fake",
        log_type=LogType.APACHE_ACCESS,
        ip_address="4.4.4.4",
        url="/../../../etc/passwd"
    )
    alerts = detector.process_entry(entry)
    assert len(alerts) == 1
    assert alerts[0].attack_type.name == "Directory Traversal"

def test_suspicious_ua():
    detector = DetectionEngine()
    entry = LogEntry(
        timestamp=datetime.now(),
        raw_message="fake",
        log_type=LogType.APACHE_ACCESS,
        ip_address="5.5.5.5",
        user_agent="sqlmap/1.4.7"
    )
    alerts = detector.process_entry(entry)
    assert len(alerts) == 1
    assert alerts[0].attack_type.name == "Suspicious User Agent"
