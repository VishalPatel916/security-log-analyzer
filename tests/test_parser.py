import pytest
import os
from datetime import datetime
from src.parser import _parse_apache_access, _parse_apache_error, _parse_auth_log, guess_log_format, parse_log_file
from src.models import LogType

def test_parse_apache_access():
    line = '192.168.1.15 - - [10/Oct/2000:13:55:36 -0700] "GET /index.html HTTP/1.1" 200 1234 "-" "Mozilla/5.0"'
    entry = _parse_apache_access(line)
    assert entry is not None
    assert entry.ip_address == "192.168.1.15"
    assert entry.method == "GET"
    assert entry.url == "/index.html"
    assert entry.status == "200"
    assert entry.log_type == LogType.APACHE_ACCESS

def test_parse_apache_error():
    line = '[Wed Oct 11 14:32:52 2000] [error] [client 127.0.0.1] client denied by server configuration'
    entry = _parse_apache_error(line)
    assert entry is not None
    assert entry.ip_address == "127.0.0.1"
    assert entry.log_type == LogType.APACHE_ERROR

def test_parse_auth_log_failure():
    line = 'May  9 15:13:01 ubuntu sshd[28593]: Failed password for invalid user admin from 192.168.1.100 port 50462 ssh2'
    entry = _parse_auth_log(line)
    assert entry is not None
    assert entry.ip_address == "192.168.1.100"
    assert entry.username == "admin"
    assert entry.event_type == "auth_failure"
    assert entry.log_type == LogType.LINUX_AUTH

def test_guess_log_format(tmp_path):
    log_file = tmp_path / "test.log"
    log_file.write_text('192.168.1.15 - - [10/Oct/2000:13:55:36 -0700] "GET / HTTP/1.1" 200 1234 "-" "curl"\n')
    assert guess_log_format(str(log_file)) == "apache_access"

def test_parse_log_file(tmp_path):
    log_file = tmp_path / "test.log"
    log_file.write_text('192.168.1.15 - - [10/Oct/2000:13:55:36 -0700] "GET / HTTP/1.1" 200 1234 "-" "curl"\n')
    entries = list(parse_log_file(str(log_file)))
    assert len(entries) == 1
    assert entries[0].ip_address == "192.168.1.15"
