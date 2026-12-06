#!/usr/bin/env python3
"""
Constants and configuration management for starship_manager.py

This module contains all constants, default configurations, and helper classes
to improve code organization and maintainability.
"""

from typing import Any
import sys


class ConfigDefaults:
    """Default configuration values."""
    
    # Cache settings
    CACHE_EXPIRY = 300  # 5 minutes; the background refresher runs every 2 minutes
    CACHE_DIR = "~/.cache/starship"
    
    # Network settings
    TIMEOUT = 3
    MAX_RETRIES = 3
    
    # API settings
    ABUSEIPDB_ENABLED = True
    
    # Display settings
    DISPLAY_MODE = "icons"
    MAX_ORG_LENGTH = 20
    
    # Schema version for cache invalidation
    SCHEMA_VERSION = 1
    
    # Default text colors
    DEFAULT_TEXT_COLORS = {
        "firewall": "green",
        "vpn": "blue",
        "egress": "blue",
        "egress_leak": "red",
        "antivirus": "yellow",
        "antivirus_absent": "red",
        "network_security": "cyan",
        "system_integrity": "magenta",
        "bitwarden": "red",
        "ssh": "white",
        "aws": "orange",
        "privacy": "purple",
        "abuse": "bright_green"
    }
    
    # Default logging configuration
    DEFAULT_LOGGING = {
        "enabled": False,
        "level": "INFO",
        "log_file": "~/.cache/starship/ip_location.log"
    }


class StatusIcons:
    """Status indicator icons and text."""
    
    # Firewall
    FIREWALL_ACTIVE = "🛡️"
    FIREWALL_INACTIVE = "🚫"
    FIREWALL_TEXT_ACTIVE = "FW+"
    FIREWALL_TEXT_INACTIVE = "FW-"
    
    # VPN
    VPN_CONNECTED = "🔒"
    VPN_DISCONNECTED = "🔓"
    VPN_TEXT_CONNECTED = "VPN+"
    VPN_TEXT_DISCONNECTED = "VPN-"

    # Egress classification (see starship_manager.classify_egress)
    EGRESS_APP = "🔒"
    EGRESS_GATEWAY = "🛰️"
    EGRESS_DIRECT = "🏠"
    EGRESS_LEAK = "🚨"
    EGRESS_TEXT_APP = "VPN+"
    EGRESS_TEXT_GATEWAY = "GW+"
    EGRESS_TEXT_DIRECT = "DIR"
    EGRESS_TEXT_LEAK = "LEAK"

    # Antivirus
    ANTIVIRUS_ACTIVE = "💉"
    ANTIVIRUS_CLAMAV = "💉"
    ANTIVIRUS_OS_ONLY = "🩹"
    ANTIVIRUS_NONE = "🦠"
    ANTIVIRUS_TEXT_ACTIVE = "AV+"
    ANTIVIRUS_TEXT_OS_ONLY = "AV△"
    ANTIVIRUS_TEXT_NONE = "AV-"

    # Network Security
    NETWORK_SECURITY = "📡"
    NETWORK_SECURITY_TEXT = "NET+"

    # System Integrity
    SYSTEM_INTEGRITY_ENABLED = "🔏"
    SYSTEM_INTEGRITY_DISABLED = "⚠️"
    SYSTEM_INTEGRITY_TEXT_ENABLED = "SIP+"
    SYSTEM_INTEGRITY_TEXT_DISABLED = "SIP-"

    # Bitwarden
    BITWARDEN_UNLOCKED = "🗝️"
    BITWARDEN_LOCKED = "🔐"
    BITWARDEN_TEXT_UNLOCKED = "BW+"
    BITWARDEN_TEXT_LOCKED = "BW-"
    
    # SSH
    SSH_ACTIVE = "🔑"
    SSH_TEXT_ACTIVE = "SSH+"
    
    # AWS
    AWS_ACTIVE = "☁️"
    AWS_TEXT_ACTIVE = "AWS+"
    
    # Privacy
    PRIVACY_ACTIVE = "🙈"
    PRIVACY_TEXT_ACTIVE = "PRIV+"

    # Abuse/Reputation
    ABUSE_CLEAN = "✅"
    ABUSE_MEDIUM = "⚠️"
    ABUSE_HIGH = "🔴"
    
    # General
    OFFLINE = "🔌 offline"
    WORLD = "🌐"


class IPServices:
    """IP service configurations."""
    
    SERVICES = [
        {
            "name": "ipinfo.io",
            "url": "https://ipinfo.io/json",
            "parser": "parse_ipinfo"
        },
        {
            "name": "ip-api.com",
            "url": "https://ip-api.com/json?fields=status,message,country,countryCode,city,regionName,org,as,query,timezone",
            "parser": "parse_ip_api"
        },
        {
            "name": "ipify",
            "url": "https://api.ipify.org?format=json",
            "parser": "parse_ipify"
        },
        {
            "name": "ifconfig.co",
            "url": "https://ifconfig.co/json",
            "parser": "parse_ifconfig"
        }
    ]
    
    # Preference order when several services return geolocation. A fixed
    # order (instead of first-response-wins) keeps the displayed country
    # stable: geo services disagree on VPN-provider IP ranges, and racing
    # them made the country flip between refreshes depending on which one
    # happened to answer first.
    GEO_PRIORITY = ["ip-api.com", "ipinfo.io", "ifconfig.co"]

    HEADERS = {'User-Agent': 'Mozilla/5.0 (compatible; starship-prompt/1.0)'}


# Fallback ISO 3166-1 alpha-2 -> country name, for services that only
# return a code (ipinfo.io, ipify). Parsers prefer a name returned by the
# service itself (ip-api.com, ifconfig.co) when one is available.
COUNTRY_NAMES = {
    "AE": "United Arab Emirates", "AR": "Argentina", "AT": "Austria",
    "AU": "Australia", "BE": "Belgium", "BG": "Bulgaria", "BR": "Brazil",
    "CA": "Canada", "CH": "Switzerland", "CL": "Chile", "CN": "China",
    "CZ": "Czechia", "DE": "Germany", "DK": "Denmark", "EE": "Estonia",
    "EG": "Egypt", "ES": "Spain", "FI": "Finland", "FR": "France",
    "GB": "United Kingdom", "GR": "Greece", "HK": "Hong Kong",
    "HR": "Croatia", "HU": "Hungary", "ID": "Indonesia", "IE": "Ireland",
    "IL": "Israel", "IN": "India", "IS": "Iceland", "IT": "Italy",
    "JP": "Japan", "KE": "Kenya", "KR": "South Korea", "LT": "Lithuania",
    "LU": "Luxembourg", "LV": "Latvia", "MX": "Mexico", "MY": "Malaysia",
    "NG": "Nigeria", "NL": "Netherlands", "NO": "Norway", "NZ": "New Zealand",
    "PH": "Philippines", "PL": "Poland", "PT": "Portugal", "RO": "Romania",
    "RS": "Serbia", "RU": "Russia", "SA": "Saudi Arabia", "SE": "Sweden",
    "SG": "Singapore", "SI": "Slovenia", "SK": "Slovakia", "TH": "Thailand",
    "TR": "Turkey", "TW": "Taiwan", "UA": "Ukraine", "US": "United States",
    "VN": "Vietnam", "ZA": "South Africa",
}


class PlatformDetector:
    """Platform detection utilities."""
    
    @staticmethod
    def is_macos() -> bool:
        """Check if running on macOS."""
        return sys.platform == "darwin"
    
    @staticmethod
    def is_linux() -> bool:
        """Check if running on Linux."""
        return sys.platform == "linux"
    
    @staticmethod
    def is_windows() -> bool:
        """Check if running on Windows."""
        return sys.platform == "win32"


class RetryConfig:
    """Retry configuration and utilities."""
    
    @staticmethod
    def calculate_backoff_delay(attempt: int, base_delay: float = 0.25, max_delay: float = 2.5) -> float:
        """
        Calculate exponential backoff delay with jitter.
        
        Args:
            attempt: Current attempt number (0-based)
            base_delay: Base delay in seconds
            max_delay: Maximum delay in seconds
            
        Returns:
            Delay in seconds
        """
        import random
        delay = min(2.0 ** attempt * base_delay + random.uniform(0, base_delay), max_delay)
        return delay


class ValidationRules:
    """Configuration validation rules."""
    
    VALID_LOG_LEVELS = ['DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL']
    VALID_DISPLAY_MODES = ['icons', 'text']
    
    @staticmethod
    def is_valid_log_level(level: str) -> bool:
        """Check if log level is valid."""
        return level.upper() in ValidationRules.VALID_LOG_LEVELS
    
    @staticmethod
    def is_valid_display_mode(mode: str) -> bool:
        """Check if display mode is valid."""
        return mode in ValidationRules.VALID_DISPLAY_MODES
    
    @staticmethod
    def is_positive_number(value: Any) -> bool:
        """Check if value is a positive number."""
        return isinstance(value, (int, float)) and value > 0
    
    @staticmethod
    def is_non_negative_integer(value: Any) -> bool:
        """Check if value is a non-negative integer."""
        return isinstance(value, int) and value >= 0
