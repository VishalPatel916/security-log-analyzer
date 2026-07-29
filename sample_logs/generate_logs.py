import random
import os
from datetime import datetime, timedelta

def generate_auth_log(filename, num_entries=500):
    ips = [f"192.168.1.{i}" for i in range(10, 20)] + ["10.0.0.5", "172.16.0.4", "203.0.113.45"]
    users = ["root", "admin", "ubuntu", "test", "user1"]
    
    with open(filename, 'w') as f:
        current_time = datetime.now() - timedelta(days=1)
        for i in range(num_entries):
            current_time += timedelta(seconds=random.randint(1, 60))
            time_str = current_time.strftime("%b %d %H:%M:%S")
            ip = random.choice(ips)
            user = random.choice(users)
            
            # Brute force simulation on a specific IP
            if ip == "203.0.113.45" and i % 10 < 8:
                f.write(f"{time_str} server sshd[1234]: Failed password for invalid user {user} from {ip} port 22 ssh2\n")
            elif random.random() < 0.2:
                f.write(f"{time_str} server sshd[1234]: Failed password for invalid user {user} from {ip} port 22 ssh2\n")
            else:
                f.write(f"{time_str} server sshd[1234]: Accepted password for {user} from {ip} port 22 ssh2\n")

def generate_apache_access(filename, num_entries=500):
    ips = [f"192.168.1.{i}" for i in range(10, 20)] + ["8.8.8.8", "1.1.1.1"]
    urls = ["/index.html", "/login.php", "/about", "/images/logo.png"]
    malicious_urls = [
        "/login.php?user=admin' OR 1=1--",
        "/?search=<script>alert(1)</script>",
        "/../../../../etc/passwd",
        "/admin/config.php"
    ]
    user_agents = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
        "curl/7.68.0",
        "nmap tool"
    ]
    
    with open(filename, 'w') as f:
        current_time = datetime.now() - timedelta(days=1)
        for i in range(num_entries):
            current_time += timedelta(seconds=random.randint(1, 60))
            time_str = current_time.strftime("%d/%b/%Y:%H:%M:%S -0700")
            ip = random.choice(ips)
            method = "GET"
            status = "200"
            ua = random.choice(user_agents)
            
            # 404 scanning simulation
            if ip == "192.168.1.15" and i % 5 != 0:
                url = f"/random_hidden_dir_{i}"
                status = "404"
            else:
                if random.random() < 0.1:
                    url = random.choice(malicious_urls)
                    if "script" in url or "1=1" in url or "etc/passwd" in url:
                        status = "403"
                else:
                    url = random.choice(urls)
                    
            f.write(f'{ip} - - [{time_str}] "{method} {url} HTTP/1.1" {status} 1234 "-" "{ua}"\n')

if __name__ == "__main__":
    os.makedirs("sample_logs", exist_ok=True)
    generate_auth_log("sample_logs/auth.log")
    generate_apache_access("sample_logs/access.log")
    print("Generated sample logs in sample_logs/")
