import csv
import json
import os
from typing import List
from datetime import datetime
from src.models import Alert
from src.config import settings
from src.logger import logger

class Reporter:
    def __init__(self):
        self.reports_dir = settings.report_directory
        os.makedirs(self.reports_dir, exist_ok=True)
        self.timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    def export_csv(self, alerts: List[Alert]) -> str:
        filepath = os.path.join(self.reports_dir, f"security_report_{self.timestamp}.csv")
        try:
            with open(filepath, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                writer.writerow(["Timestamp", "IP", "Attack Type", "Severity", "MITRE Technique", "Reason", "Recommendation", "Count"])
                for alert in alerts:
                    writer.writerow([
                        alert.timestamp.isoformat(),
                        alert.ip,
                        alert.attack_type.name,
                        alert.attack_type.severity.value,
                        alert.attack_type.mitre_technique,
                        alert.reason,
                        alert.recommendation,
                        alert.count
                    ])
            logger.info(f"Exported CSV report to {filepath}")
            return filepath
        except Exception as e:
            logger.error(f"Failed to export CSV: {e}")
            return ""

    def export_json(self, alerts: List[Alert]) -> str:
        filepath = os.path.join(self.reports_dir, f"security_report_{self.timestamp}.json")
        try:
            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump([alert.to_dict() for alert in alerts], f, indent=4)
            logger.info(f"Exported JSON report to {filepath}")
            return filepath
        except Exception as e:
            logger.error(f"Failed to export JSON: {e}")
            return ""

    def export_txt(self, alerts: List[Alert]) -> str:
        filepath = os.path.join(self.reports_dir, f"security_report_{self.timestamp}.txt")
        try:
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write("="*50 + "\n")
                f.write("SECURITY LOG ANALYZER REPORT\n")
                f.write("="*50 + "\n\n")
                f.write(f"Generated at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write(f"Total Alerts: {len(alerts)}\n\n")
                
                for alert in alerts:
                    f.write(f"[{alert.attack_type.severity.value}] {alert.attack_type.name}\n")
                    f.write(f"Time:       {alert.timestamp}\n")
                    f.write(f"IP:         {alert.ip}\n")
                    f.write(f"MITRE:      {alert.attack_type.mitre_technique} - {alert.attack_type.mitre_description}\n")
                    f.write(f"Reason:     {alert.reason}\n")
                    f.write(f"Action:     {alert.recommendation}\n")
                    f.write("-" * 50 + "\n")
            logger.info(f"Exported TXT report to {filepath}")
            return filepath
        except Exception as e:
            logger.error(f"Failed to export TXT: {e}")
            return ""
            
    def export_html(self, alerts: List[Alert]) -> str:
        """Exports a simple HTML report."""
        filepath = os.path.join(self.reports_dir, f"security_report_{self.timestamp}.html")
        try:
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write("<html><head><title>Security Report</title>")
                f.write("<style>body {font-family: Arial;} table {width: 100%; border-collapse: collapse;} th, td {border: 1px solid #ddd; padding: 8px;} th {background-color: #f2f2f2;} .HIGH, .CRITICAL {color: red;} .MEDIUM {color: orange;}</style>")
                f.write("</head><body>")
                f.write("<h2>Security Log Analyzer Report</h2>")
                f.write("<table><tr><th>Timestamp</th><th>IP</th><th>Attack Type</th><th>Severity</th><th>Reason</th><th>Recommendation</th></tr>")
                
                for alert in alerts:
                    sev = alert.attack_type.severity.value
                    f.write(f"<tr><td>{alert.timestamp}</td><td>{alert.ip}</td><td>{alert.attack_type.name}</td><td class='{sev}'>{sev}</td><td>{alert.reason}</td><td>{alert.recommendation}</td></tr>")
                
                f.write("</table></body></html>")
            logger.info(f"Exported HTML report to {filepath}")
            return filepath
        except Exception as e:
            logger.error(f"Failed to export HTML: {e}")
            return ""
