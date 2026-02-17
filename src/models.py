"""
Data models for CVE status tracking
"""

from dataclasses import dataclass, field
from typing import List, Optional
from enum import Enum
from datetime import datetime


class CVEStatus(Enum):
    """CVE patch status enumeration"""
    PATCHED = "patched"
    AVAILABLE = "available"
    NOT_AVAILABLE = "not_available"
    NOT_APPLICABLE = "not_applicable"
    UNKNOWN = "unknown"
    ERROR = "error"


class Severity(Enum):
    """Security severity levels"""
    CRITICAL = "Critical"
    IMPORTANT = "Important"
    MODERATE = "Moderate"
    LOW = "Low"
    UNKNOWN = "Unknown"


@dataclass
class SystemInfo:
    """Information about the target system"""
    os_name: str
    os_version: str
    package_manager: str
    
    def __str__(self):
        return f"{self.os_name} {self.os_version} ({self.package_manager})"


@dataclass
class CVEResult:
    """Result of CVE status check"""
    cve: str
    status: CVEStatus
    advisory: Optional[str] = None
    packages: List[str] = field(default_factory=list)
    severity: Severity = Severity.UNKNOWN
    description: Optional[str] = None
    error_message: Optional[str] = None
    
    def to_dict(self):
        """Convert to dictionary for JSON serialization"""
        return {
            'cve': self.cve,
            'status': self.status.value,
            'advisory': self.advisory,
            'packages': self.packages,
            'severity': self.severity.value,
            'description': self.description,
            'error_message': self.error_message
        }


@dataclass
class ScanReport:
    """Complete scan report"""
    timestamp: datetime
    system: SystemInfo
    results: List[CVEResult]
    
    @property
    def summary(self):
        """Generate summary statistics"""
        total = len(self.results)
        status_counts = {}
        for status in CVEStatus:
            count = sum(1 for r in self.results if r.status == status)
            if count > 0:
                status_counts[status.value] = count
        
        return {
            'total': total,
            **status_counts
        }
    
    def to_dict(self):
        """Convert to dictionary for JSON serialization"""
        return {
            'timestamp': self.timestamp.isoformat(),
            'system': {
                'os': self.system.os_name,
                'version': self.system.os_version,
                'package_manager': self.system.package_manager
            },
            'summary': self.summary,
            'results': [r.to_dict() for r in self.results]
        }
