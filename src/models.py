from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional, Dict

class Severity(Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

class LogType(Enum):
    APACHE_ACCESS = "apache_access"
    APACHE_ERROR = "apache_error"
    LINUX_AUTH = "linux_auth"
    UNKNOWN = "unknown"

@dataclass
class LogEntry:
    timestamp: datetime
    raw_message: str
    log_type: LogType = LogType.UNKNOWN
    ip_address: Optional[str] = None
    username: Optional[str] = None
    status: Optional[str] = None
    request: Optional[str] = None
    method: Optional[str] = None
    url: Optional[str] = None
    user_agent: Optional[str] = None
    event_type: Optional[str] = None

@dataclass
class AttackType:
    name: str
    mitre_technique: str
    mitre_description: str
    severity: Severity

# Defined Attack Types based on MITRE ATT&CK
ATTACK_TYPES = {
    "brute_force": AttackType("Brute Force", "T1110", "Credential Access", Severity.HIGH),
    "ssh_failure": AttackType("SSH Authentication Failure", "T1110.001", "Password Guessing", Severity.MEDIUM),
    "port_scan": AttackType("Port Scan / Enumeration", "T1046", "Network Service Discovery", Severity.MEDIUM),
    "directory_traversal": AttackType("Directory Traversal", "T1190", "Exploit Public-Facing Application", Severity.HIGH),
    "suspicious_ua": AttackType("Suspicious User Agent", "T1595.002", "Active Scanning: Vulnerability Scanning", Severity.LOW),
    "sqli": AttackType("SQL Injection", "T1190", "Exploit Public-Facing Application", Severity.CRITICAL),
    "xss": AttackType("Cross-Site Scripting (XSS)", "T1190", "Exploit Public-Facing Application", Severity.HIGH),
    "404_enumeration": AttackType("Repeated 404 Enumeration", "T1595.001", "Active Scanning: Scanning IP Blocks", Severity.LOW),
    "credential_stuffing": AttackType("Credential Stuffing Indicator", "T1110.004", "Credential Stuffing", Severity.CRITICAL),
    "basic_ddos": AttackType("Basic DDoS Indicator", "T1498", "Network Denial of Service", Severity.HIGH),
}

@dataclass
class Alert:
    timestamp: datetime
    ip: str
    attack_type: AttackType
    reason: str
    recommendation: str
    count: int = 1
    
    def to_dict(self) -> Dict:
        return {
            "timestamp": self.timestamp.isoformat(),
            "ip": self.ip,
            "attack_type": self.attack_type.name,
            "mitre_technique": self.attack_type.mitre_technique,
            "severity": self.attack_type.severity.value,
            "reason": self.reason,
            "recommendation": self.recommendation,
            "count": self.count
        }
