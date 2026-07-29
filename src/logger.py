import logging
import os
from logging.handlers import RotatingFileHandler
from src.config import settings

def setup_logger(name: str = "security_analyzer") -> logging.Logger:
    """Configures and returns a logger instance with rotating file handler."""
    logger = logging.getLogger(name)
    
    if not logger.handlers:
        # Create log directory if it doesn't exist
        os.makedirs(settings.log_directory, exist_ok=True)
        
        # Set base log level
        level = getattr(logging, settings.log_level.upper(), logging.INFO)
        logger.setLevel(level)
        
        # Formatter
        formatter = logging.Formatter(
            '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        )
        
        # File Handler (Rotate after 5MB, keep 5 backups)
        log_file = os.path.join(settings.log_directory, "application.log")
        file_handler = RotatingFileHandler(
            log_file, maxBytes=5 * 1024 * 1024, backupCount=5
        )
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
        
        # Console Handler
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(formatter)
        logger.addHandler(console_handler)
        
    return logger

# Global logger instance
logger = setup_logger()
