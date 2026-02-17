"""
Unit tests for data models
"""

import unittest
from datetime import datetime
from src.models import (
    CVEStatus, Severity, SystemInfo, CVEResult, ScanReport
)


class TestModels(unittest.TestCase):
    """Test cases for data models"""
    
    def test_system_info(self):
        """Test SystemInfo creation and string representation"""
        system = SystemInfo(
            os_name='RHEL',
            os_version='8.5',
            package_manager='dnf'
        )
        
        self.assertEqual(system.os_name, 'RHEL')
        self.assertEqual(system.os_version, '8.5')
        self.assertEqual(system.package_manager, 'dnf')
        self.assertIn('RHEL', str(system))
        self.assertIn('8.5', str(system))
    
    def test_cve_result(self):
        """Test CVEResult creation"""
        result = CVEResult(
            cve='CVE-2023-1234',
            status=CVEStatus.PATCHED,
            advisory='RHSA-2023:1234',
            packages=['openssl-1.1.1k'],
            severity=Severity.IMPORTANT
        )
        
        self.assertEqual(result.cve, 'CVE-2023-1234')
        self.assertEqual(result.status, CVEStatus.PATCHED)
        self.assertEqual(result.advisory, 'RHSA-2023:1234')
        self.assertEqual(len(result.packages), 1)
    
    def test_cve_result_to_dict(self):
        """Test CVEResult serialization to dict"""
        result = CVEResult(
            cve='CVE-2023-1234',
            status=CVEStatus.AVAILABLE,
            severity=Severity.CRITICAL
        )
        
        data = result.to_dict()
        
        self.assertEqual(data['cve'], 'CVE-2023-1234')
        self.assertEqual(data['status'], 'available')
        self.assertEqual(data['severity'], 'Critical')
    
    def test_scan_report_summary(self):
        """Test ScanReport summary generation"""
        system = SystemInfo('RHEL', '8.5', 'dnf')
        results = [
            CVEResult('CVE-2023-1', CVEStatus.PATCHED),
            CVEResult('CVE-2023-2', CVEStatus.PATCHED),
            CVEResult('CVE-2023-3', CVEStatus.AVAILABLE),
            CVEResult('CVE-2023-4', CVEStatus.NOT_AVAILABLE),
        ]
        
        report = ScanReport(
            timestamp=datetime.now(),
            system=system,
            results=results
        )
        
        summary = report.summary
        
        self.assertEqual(summary['total'], 4)
        self.assertEqual(summary['patched'], 2)
        self.assertEqual(summary['available'], 1)
        self.assertEqual(summary['not_available'], 1)
    
    def test_scan_report_to_dict(self):
        """Test ScanReport serialization to dict"""
        system = SystemInfo('RHEL', '8.5', 'dnf')
        results = [
            CVEResult('CVE-2023-1', CVEStatus.PATCHED)
        ]
        
        report = ScanReport(
            timestamp=datetime.now(),
            system=system,
            results=results
        )
        
        data = report.to_dict()
        
        self.assertIn('timestamp', data)
        self.assertIn('system', data)
        self.assertIn('summary', data)
        self.assertIn('results', data)
        self.assertEqual(data['system']['os'], 'RHEL')
        self.assertEqual(len(data['results']), 1)


if __name__ == '__main__':
    unittest.main()
