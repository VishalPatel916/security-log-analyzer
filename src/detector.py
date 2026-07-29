import re
import urllib.parse
from datetime import datetime, timedelta
from typing import List, Dict, Tuple
from src.models import LogEntry, Alert, ATTACK_TYPES, LogType
from src.config import settings

class DetectionEngine:
    def __init__(self):
        self.failed_logins: Dict[str, List[datetime]] = {}
        self.http_errors: Dict[str, List[datetime]] = {}
        self.requests_404: Dict[str, List[datetime]] = {}
        self.alerts: List[Alert] = []
        
        # Suspicious User Agents Pattern
        self.suspicious_ua_pattern = re.compile(
            r'(nmap|curl|wget|python-requests|sqlmap|nikto|dirb|masscan|zmap)', re.IGNORECASE
        )
        
        # SQL Injection Patterns
        self.sqli_pattern = re.compile(
            r'(?i)(union\s+select|select\s+.*\s+from|insert\s+into|update\s+.*\s+set|delete\s+from|drop\s+table|sleep\s*\(|\s+or\s+1=1|\s+and\s+1=1)'
        )
        
        # XSS Patterns
        self.xss_pattern = re.compile(
            r'(?i)(<script>|%3Cscript%3E|javascript:|onerror=|onload=|eval\()'
        )
        
        # Directory Traversal Pattern
        self.dir_traversal_pattern = re.compile(
            r'(?i)(\.\./|\.\.\\|%2e%2e%2f|%2e%2e%5c|/etc/passwd|/Windows/System32)'
        )

    def process_entry(self, entry: LogEntry) -> List[Alert]:
        new_alerts = []
        
        if not entry.ip_address:
            return new_alerts
            
        ip = entry.ip_address
        now = entry.timestamp

        # 1. SSH / Auth Brute Force
        if entry.log_type == LogType.LINUX_AUTH and entry.event_type == "auth_failure":
            self._cleanup_old_records(self.failed_logins, now, settings.time_window_minutes)
            if ip not in self.failed_logins:
                self.failed_logins[ip] = []
            self.failed_logins[ip].append(now)
            
            if len(self.failed_logins[ip]) >= settings.failed_login_threshold:
                alert = Alert(
                    timestamp=now,
                    ip=ip,
                    attack_type=ATTACK_TYPES["brute_force"],
                    reason=f"{len(self.failed_logins[ip])} failed logins in {settings.time_window_minutes} minutes.",
                    recommendation="Block IP temporarily. Review authentication logs. Enable MFA.",
                    count=len(self.failed_logins[ip])
                )
                if not self._is_duplicate_alert(alert):
                    new_alerts.append(alert)
                    self.alerts.append(alert)

        # 2. Apache Access Checks
        if entry.log_type == LogType.APACHE_ACCESS:
            url = urllib.parse.unquote(entry.url or "")
            
            # Suspicious User Agent
            if entry.user_agent and self.suspicious_ua_pattern.search(entry.user_agent):
                alert = Alert(
                    timestamp=now, ip=ip, attack_type=ATTACK_TYPES["suspicious_ua"],
                    reason=f"Suspicious User-Agent detected: {entry.user_agent}",
                    recommendation="Monitor traffic from this IP for further malicious activity."
                )
                if not self._is_duplicate_alert(alert):
                    new_alerts.append(alert)
                    self.alerts.append(alert)
                    
            # SQL Injection
            if self.sqli_pattern.search(url):
                alert = Alert(
                    timestamp=now, ip=ip, attack_type=ATTACK_TYPES["sqli"],
                    reason=f"SQL Injection payload found in URL: {url}",
                    recommendation="Ensure application uses parameterized queries. Implement WAF."
                )
                if not self._is_duplicate_alert(alert):
                    new_alerts.append(alert)
                    self.alerts.append(alert)

            # XSS
            if self.xss_pattern.search(url):
                alert = Alert(
                    timestamp=now, ip=ip, attack_type=ATTACK_TYPES["xss"],
                    reason=f"XSS payload found in URL: {url}",
                    recommendation="Encode all user input on output. Implement CSP headers."
                )
                if not self._is_duplicate_alert(alert):
                    new_alerts.append(alert)
                    self.alerts.append(alert)
                    
            # Directory Traversal
            if self.dir_traversal_pattern.search(url):
                alert = Alert(
                    timestamp=now, ip=ip, attack_type=ATTACK_TYPES["directory_traversal"],
                    reason=f"Directory traversal payload found in URL: {url}",
                    recommendation="Sanitize file paths. Do not allow direct object references."
                )
                if not self._is_duplicate_alert(alert):
                    new_alerts.append(alert)
                    self.alerts.append(alert)
                    
            # 404 Enumeration / DirBuster
            if entry.status == '404':
                self._cleanup_old_records(self.requests_404, now, settings.http_error_window_minutes)
                if ip not in self.requests_404:
                    self.requests_404[ip] = []
                self.requests_404[ip].append(now)
                
                if len(self.requests_404[ip]) >= settings.http_error_threshold:
                    alert = Alert(
                        timestamp=now, ip=ip, attack_type=ATTACK_TYPES["404_enumeration"],
                        reason=f"{len(self.requests_404[ip])} 404 errors in {settings.http_error_window_minutes} minutes.",
                        recommendation="Block IP. Monitor for application mapping.",
                        count=len(self.requests_404[ip])
                    )
                    if not self._is_duplicate_alert(alert):
                        new_alerts.append(alert)
                        self.alerts.append(alert)

            # Port Scan / General HTTP Errors (400, 401, 403, 405)
            if entry.status and entry.status.startswith('4') and entry.status != '404':
                self._cleanup_old_records(self.http_errors, now, settings.port_scan_window_minutes)
                if ip not in self.http_errors:
                    self.http_errors[ip] = []
                self.http_errors[ip].append(now)
                
                if len(self.http_errors[ip]) >= settings.port_scan_threshold:
                    alert = Alert(
                        timestamp=now, ip=ip, attack_type=ATTACK_TYPES["port_scan"],
                        reason=f"{len(self.http_errors[ip])} HTTP client errors in {settings.port_scan_window_minutes} minutes.",
                        recommendation="Investigate potential port scanning or active vulnerability scanning.",
                        count=len(self.http_errors[ip])
                    )
                    if not self._is_duplicate_alert(alert):
                        new_alerts.append(alert)
                        self.alerts.append(alert)

        return new_alerts

    def _cleanup_old_records(self, tracker: Dict[str, List[datetime]], current_time: datetime, window_minutes: int):
        """Removes timestamps older than the time window."""
        cutoff_time = current_time - timedelta(minutes=window_minutes)
        for ip in list(tracker.keys()):
            tracker[ip] = [t for t in tracker[ip] if t >= cutoff_time]
            if not tracker[ip]:
                del tracker[ip]
                
    def _is_duplicate_alert(self, alert: Alert, time_window_seconds: int = 60) -> bool:
        """Prevents flooding by checking if a similar alert was generated recently for the same IP."""
        for existing in reversed(self.alerts[-50:]):  # Check last 50 alerts
            if (existing.ip == alert.ip and 
                existing.attack_type.name == alert.attack_type.name and 
                abs((existing.timestamp - alert.timestamp).total_seconds()) < time_window_seconds):
                # We found a recent duplicate, we can update the existing one's count instead of spamming
                existing.count = alert.count
                return True
        return False
