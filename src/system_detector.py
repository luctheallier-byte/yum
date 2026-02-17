"""
System detection for identifying OS and package manager
"""

import platform
import subprocess
import shutil
from pathlib import Path
from typing import Optional
from .models import SystemInfo


class SystemDetector:
    """Detects system information and package manager availability"""
    
    @staticmethod
    def detect_os() -> tuple[str, str]:
        """Detect operating system name and version
        
        Returns:
            Tuple of (os_name, os_version)
        """
        # Try to read /etc/os-release (standard on modern Linux)
        os_release_file = Path('/etc/os-release')
        if os_release_file.exists():
            os_info = {}
            with open(os_release_file, 'r') as f:
                for line in f:
                    line = line.strip()
                    if '=' in line:
                        key, value = line.split('=', 1)
                        # Remove quotes
                        value = value.strip('"').strip("'")
                        os_info[key] = value
            
            name = os_info.get('NAME', 'Unknown')
            version = os_info.get('VERSION_ID', os_info.get('VERSION', 'Unknown'))
            
            # Normalize RHEL variants
            if 'Red Hat' in name or 'RHEL' in name:
                name = 'RHEL'
            elif 'CentOS' in name:
                name = 'CentOS'
            elif 'Rocky' in name:
                name = 'Rocky Linux'
            elif 'AlmaLinux' in name:
                name = 'AlmaLinux'
            
            return name, version
        
        # Fallback to /etc/redhat-release
        redhat_release = Path('/etc/redhat-release')
        if redhat_release.exists():
            with open(redhat_release, 'r') as f:
                release_str = f.read().strip()
            
            # Parse version from release string
            if 'Red Hat' in release_str or 'RHEL' in release_str:
                name = 'RHEL'
            elif 'CentOS' in release_str:
                name = 'CentOS'
            else:
                name = release_str.split()[0]
            
            # Extract version number
            import re
            version_match = re.search(r'\d+(\.\d+)?', release_str)
            version = version_match.group(0) if version_match else 'Unknown'
            
            return name, version
        
        # Last resort - use platform module
        return platform.system(), platform.release()
    
    @staticmethod
    def detect_package_manager() -> Optional[str]:
        """Detect available package manager (dnf or yum)
        
        Returns:
            'dnf', 'yum', or None if neither is available
        """
        # Check for dnf first (preferred on RHEL 8+)
        if shutil.which('dnf'):
            return 'dnf'
        elif shutil.which('yum'):
            return 'yum'
        else:
            return None
    
    @staticmethod
    def check_security_plugin() -> bool:
        """Check if yum-plugin-security is installed (for yum on RHEL 6/7)
        
        Note: DNF has security support built-in
        """
        try:
            result = subprocess.run(
                ['rpm', '-q', 'yum-plugin-security'],
                capture_output=True,
                text=True,
                timeout=5
            )
            return result.returncode == 0
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return False
    
    @staticmethod
    def check_repo_access(package_manager: str) -> bool:
        """Check if repositories are accessible
        
        Args:
            package_manager: 'yum' or 'dnf'
        """
        try:
            result = subprocess.run(
                [package_manager, 'repolist', '--quiet'],
                capture_output=True,
                text=True,
                timeout=30
            )
            return result.returncode == 0
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return False
    
    @staticmethod
    def get_system_info() -> SystemInfo:
        """Get complete system information
        
        Returns:
            SystemInfo object
        
        Raises:
            RuntimeError: If package manager is not available
        """
        os_name, os_version = SystemDetector.detect_os()
        package_manager = SystemDetector.detect_package_manager()
        
        if package_manager is None:
            raise RuntimeError(
                "Neither 'yum' nor 'dnf' package manager found. "
                "This tool only works on RHEL/CentOS systems."
            )
        
        return SystemInfo(
            os_name=os_name,
            os_version=os_version,
            package_manager=package_manager
        )
    
    @staticmethod
    def verify_requirements(system: SystemInfo) -> list[str]:
        """Verify system meets requirements and return any warnings
        
        Args:
            system: SystemInfo object
        
        Returns:
            List of warning messages
        """
        warnings = []
        
        # Check if it's a supported OS
        supported_os = ['RHEL', 'CentOS', 'Rocky Linux', 'AlmaLinux']
        if not any(os in system.os_name for os in supported_os):
            warnings.append(
                f"Warning: {system.os_name} is not officially supported. "
                "This tool is designed for RHEL/CentOS systems."
            )
        
        # Check for security plugin on yum
        if system.package_manager == 'yum':
            if not SystemDetector.check_security_plugin():
                warnings.append(
                    "Warning: yum-plugin-security is not installed. "
                    "Install it with: sudo yum install yum-plugin-security"
                )
        
        # Check repo access
        if not SystemDetector.check_repo_access(system.package_manager):
            warnings.append(
                "Warning: Unable to access package repositories. "
                "Check your network connection and repository configuration."
            )
        
        return warnings
