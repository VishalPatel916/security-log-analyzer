import sys
import os

# Add parent directory to sys.path so we can import from 'src'
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from tqdm import tqdm

from src.cli import get_args
from src.config import settings, load_config
from src.parser import parse_log_file
from src.detector import DetectionEngine
from src.reporter import Reporter
from src.geoip import GeoIPLookup
from src.logger import logger
from src.monitor import monitor_logs

console = Console()

LOGO = r"""
  ____                       _ _          _                   
 / ___|  ___  ___ _   _ _ __(_) |_ _   _ | |    ___   __ _    
 \___ \ / _ \/ __| | | | '__| | __| | | || |   / _ \ / _` |   
  ___) |  __/ (__| |_| | |  | | |_| |_| || |__| (_) | (_| |   
 |____/ \___|\___|\__,_|_|  |_|\__|\__, ||_____\___/ \__, |   
                                   |___/             |___/    
    _                _                     
   / \   _ __   __ _| |_   _ _______ _ __  
  / _ \ | '_ \ / _` | | | | |_  / _ \ '__| 
 / ___ \| | | | (_| | | |_| |/ /  __/ |    
/_/   \_\_| |_|\__,_|_|\__, /___\___|_|    
                       |___/               
"""

def print_alert(alert, geoip_lookup):
    geo_info = geoip_lookup.lookup(alert.ip)
    location = f"{geo_info.get('city')}, {geo_info.get('country')}" if geo_info else "Unknown"
    
    panel_content = Text()
    panel_content.append(f"Possible {alert.attack_type.name}\n\n", style="bold red")
    panel_content.append(f"IP:          {alert.ip} ({location})\n")
    if alert.count > 1:
        panel_content.append(f"Count:       {alert.count}\n")
    panel_content.append(f"Severity:    {alert.attack_type.severity.value}\n")
    panel_content.append(f"MITRE:       {alert.attack_type.mitre_technique} - {alert.attack_type.mitre_description}\n")
    panel_content.append(f"Reason:      {alert.reason}\n")
    panel_content.append(f"Action:      {alert.recommendation}")
    
    border_style = "red" if alert.attack_type.severity.value in ["HIGH", "CRITICAL"] else "yellow"
    
    console.print(Panel(panel_content, title="[bold]ALERT[/bold]", border_style=border_style, width=60))

def run_dashboard():
    # Import dashboard locally to avoid circular dependencies or loading flask if not needed
    try:
        from src.dashboard import app
        console.print(f"[bold green]Starting Dashboard on http://{settings.dashboard_host}:{settings.dashboard_port}[/bold green]")
        app.run(host=settings.dashboard_host, port=settings.dashboard_port, debug=settings.dashboard_debug)
    except ImportError as e:
        console.print(f"[bold red]Failed to start dashboard: {e}[/bold red]")
        sys.exit(1)

def main():
    args = get_args()
    
    # Reload config if custom provided
    if args.config != 'config.yaml' and os.path.exists(args.config):
        global settings
        settings = load_config(args.config)
        
    # Override settings from CLI
    if args.threshold:
        settings.failed_login_threshold = args.threshold
    if args.window:
        settings.time_window_minutes = args.window

    console.print(f"[bold cyan]{LOGO}[/bold cyan]")
    
    if args.dashboard:
        run_dashboard()
        return

    if not args.log_file:
        console.print("[bold red]Error:[/bold red] log_file is required unless running --dashboard.")
        sys.exit(1)

    if not os.path.exists(args.log_file):
        console.print(f"[bold red]Error:[/bold red] Log file '{args.log_file}' not found.")
        sys.exit(1)

    detector = DetectionEngine()
    reporter = Reporter()
    geoip = GeoIPLookup()
    all_alerts = []

    if args.monitor:
        def handle_new_entry(entry):
            alerts = detector.process_entry(entry)
            for alert in alerts:
                all_alerts.append(alert)
                print_alert(alert, geoip)
        try:
            monitor_logs(args.log_file, handle_new_entry)
        except KeyboardInterrupt:
            pass
    else:
        # Standard analysis
        console.print(f"Analyzing {args.log_file}...")
        
        # We need the file size for the progress bar, approximate by lines
        # (This is just for UX, taking a small perf hit to count lines)
        num_lines = sum(1 for _ in open(args.log_file, 'r', encoding='utf-8', errors='replace'))
        
        entries = parse_log_file(args.log_file)
        
        for entry in tqdm(entries, total=num_lines, desc="Parsing Logs", unit="lines"):
            alerts = detector.process_entry(entry)
            for alert in alerts:
                all_alerts.append(alert)
                print_alert(alert, geoip)
                
    console.print(f"\n[bold green]Analysis Complete. Total Alerts: {len(all_alerts)}[/bold green]")
    
    # Export reports
    if all_alerts:
        if args.csv:
            reporter.export_csv(all_alerts)
        if args.json:
            reporter.export_json(all_alerts)
        if args.txt:
            reporter.export_txt(all_alerts)
        if args.html:
            reporter.export_html(all_alerts)
            
        if any([args.csv, args.json, args.txt, args.html]):
            console.print("[bold green]Reports generated in the reports/ directory.[/bold green]")

if __name__ == "__main__":
    main()
