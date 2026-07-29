import argparse

def get_args():
    parser = argparse.ArgumentParser(
        description="Security Log Analyzer - Detect suspicious activities in your logs.",
        formatter_class=argparse.RawTextHelpFormatter
    )
    
    parser.add_argument('log_file', type=str, nargs='?', help='Path to the log file to analyze.')
    
    # Output formats
    parser.add_argument('--csv', action='store_true', help='Export alerts to CSV')
    parser.add_argument('--json', action='store_true', help='Export alerts to JSON')
    parser.add_argument('--txt', action='store_true', help='Export alerts to TXT report')
    parser.add_argument('--html', action='store_true', help='Export alerts to HTML report')
    
    # Threshold overrides
    parser.add_argument('--threshold', type=int, help='Override failed login threshold')
    parser.add_argument('--window', type=int, help='Override time window (minutes) for brute force detection')
    
    # Configuration
    parser.add_argument('--config', type=str, default='config.yaml', help='Path to configuration file')
    
    # Dashboard
    parser.add_argument('--dashboard', action='store_true', help='Launch the Flask Dashboard')
    
    # Live monitoring
    parser.add_argument('--monitor', action='store_true', help='Live monitor the log file (tail -f style)')

    return parser.parse_args()
