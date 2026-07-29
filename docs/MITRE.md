# MITRE ATT&CK Mappings

This project maps detected anomalies to the MITRE ATT&CK framework to provide context on the attacker's tactics and techniques.

| Detection Module | MITRE Technique ID | MITRE Name | Description |
| :--- | :--- | :--- | :--- |
| Brute Force | **T1110** | Credential Access | Adversaries may use brute force techniques to gain access to accounts. |
| SSH Failure | **T1110.001** | Password Guessing | Repeated authentication failures targeting SSH. |
| Port Scan / Enumeration | **T1046** | Network Service Discovery | Adversaries may attempt to get a listing of services listening on remote hosts. |
| Directory Traversal | **T1190** | Exploit Public-Facing Application | Adversaries may attempt to exploit a weakness in an Internet-facing application (Path Traversal). |
| Suspicious User Agent | **T1595.002** | Vulnerability Scanning | Active scanning using automated tools. |
| SQL Injection | **T1190** | Exploit Public-Facing Application | Injecting malicious SQL statements into entry fields. |
| XSS | **T1190** | Exploit Public-Facing Application | Injecting malicious scripts into trusted websites. |
| 404 Enumeration | **T1595.001** | Scanning IP Blocks | Blindly scanning for hidden files, directories, or applications. |
| Credential Stuffing | **T1110.004** | Credential Stuffing | Using breached credentials to gain access. |
| Basic DDoS Indicator | **T1498** | Network Denial of Service | Flooding the application with requests to degrade service. |
