import yaml
import os
from dataclasses import dataclass
from typing import Dict, Any

@dataclass
class Config:
    failed_login_threshold: int = 5
    time_window_minutes: int = 5
    port_scan_threshold: int = 20
    port_scan_window_minutes: int = 1
    http_error_threshold: int = 15
    http_error_window_minutes: int = 2
    report_directory: str = "reports"
    log_directory: str = "logs"
    log_level: str = "INFO"
    log_retention_days: int = 7
    geoip_api_url: str = "http://ip-api.com/json/"
    dashboard_port: int = 5050
    dashboard_host: str = "127.0.0.1"
    dashboard_debug: bool = False

def load_config(config_path: str = "config.yaml") -> Config:
    """Loads configuration from a YAML file. Returns default config if file is missing."""
    if not os.path.exists(config_path):
        return Config()
    
    with open(config_path, "r", encoding="utf-8") as f:
        try:
            data = yaml.safe_load(f)
            if data is None:
                return Config()
            
            # Filter only known configuration keys to avoid TypeError on unknown keys
            valid_keys = Config.__dataclass_fields__.keys()
            filtered_data = {k: v for k, v in data.items() if k in valid_keys}
            return Config(**filtered_data)
        except Exception as e:
            # Fallback to default if there's an error parsing
            print(f"Error loading config file: {e}. Using defaults.")
            return Config()

# Global default instance
settings = load_config()
