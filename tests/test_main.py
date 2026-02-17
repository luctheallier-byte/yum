"""
Unit tests for main entry point
"""

import unittest
from unittest.mock import patch, MagicMock, mock_open
import sys
from io import StringIO
from datetime import datetime
from src.main import main
from src.models import SystemInfo, CVEStatus, CVEResult, ScanReport, Severity


class TestMain(unittest.TestCase):
    """Test cases for main() function"""
    
    def _create_mock_system(self):
        """Helper to create a properly mocked SystemInfo"""
        return SystemInfo(
            os_name='CentOS',
            os_version='7.9.2009',
            package_manager='yum'
        )
    
    def _create_mock_result(self, cve='CVE-2023-1234', status=CVEStatus.PATCHED):
        """Helper to create a properly mocked CVEResult"""
        return CVEResult(
            cve=cve,
            status=status,
            advisory='RHSA-2023:1234',
            packages=['package-1.0-1'],
            severity=Severity.IMPORTANT
        )
    
    @patch('src.main.SystemDetector')
    @patch('src.main.CVEAnalyzer')
    @patch('src.main.ReportGenerator')
    @patch('sys.argv', ['vuln-check', 'CVE-2023-1234'])
    def test_basic_cve_check(self, mock_report_gen, mock_analyzer_class, mock_detector):
        """Test basic CVE check from command line"""
        # Mock system detection
        mock_system = self._create_mock_system()
        mock_detector.get_system_info.return_value = mock_system
        mock_detector.verify_requirements.return_value = []
        
        # Mock analyzer
        mock_analyzer = MagicMock()
        mock_result = self._create_mock_result()
        mock_analyzer.analyze_cves.return_value = [mock_result]
        mock_analyzer_class.return_value = mock_analyzer
        
        # Mock report generator
        mock_report_gen.generate_console.return_value = "Mock report"
        
        # Run main
        with patch('sys.stdout', new=StringIO()):
            exit_code = main()
        
        self.assertEqual(exit_code, 0)
        mock_analyzer.analyze_cves.assert_called_once()
    
    @patch('src.main.SystemDetector')
    @patch('sys.argv', ['vuln-check'])
    def test_no_cves_provided(self, mock_detector):
        """Test error when no CVEs provided"""
        mock_detector.get_system_info.return_value = self._create_mock_system()
        
        with patch('sys.stderr', new=StringIO()):
            with self.assertRaises(SystemExit):
                main()
    
    @patch('src.main.SystemDetector')
    @patch('src.main.CVEAnalyzer')
    @patch('src.main.CVEInputHandler')
    @patch('src.main.ReportGenerator')
    @patch('sys.argv', ['vuln-check', '--input', 'test.json'])
    def test_input_file(self, mock_report_gen, mock_handler, mock_analyzer_class, mock_detector):
        """Test reading CVEs from input file"""
        mock_system = self._create_mock_system()
        mock_detector.get_system_info.return_value = mock_system
        mock_detector.verify_requirements.return_value = []
        mock_handler.parse_input.return_value = ['CVE-2023-1234']
        
        # Mock analyzer
        mock_analyzer = MagicMock()
        mock_result = self._create_mock_result()
        mock_analyzer.analyze_cves.return_value = [mock_result]
        mock_analyzer_class.return_value = mock_analyzer
        
        # Mock report generator
        mock_report_gen.generate_console.return_value = "Mock report"
        
        with patch('sys.stdout', new=StringIO()):
            exit_code = main()
        
        self.assertEqual(exit_code, 0)
        mock_handler.parse_input.assert_called_once_with('test.json', None)
    
    @patch('src.main.SystemDetector')
    @patch('src.main.CVEAnalyzer')
    @patch('sys.argv', ['vuln-check', '--list-all'])
    def test_list_all_cves(self, mock_analyzer_class, mock_detector):
        """Test --list-all flag"""
        mock_detector.get_system_info.return_value = self._create_mock_system()
        mock_detector.verify_requirements.return_value = []
        
        mock_analyzer = MagicMock()
        mock_analyzer.get_available_cves.return_value = ['CVE-2023-1', 'CVE-2023-2']
        mock_analyzer_class.return_value = mock_analyzer
        
        with patch('sys.stdout', new=StringIO()) as stdout:
            exit_code = main()
        
        self.assertEqual(exit_code, 0)
        mock_analyzer.get_available_cves.assert_called_once()
    
    @patch('src.main.SystemDetector')
    @patch('src.main.CVEAnalyzer')
    @patch('src.main.ReportGenerator')
    @patch('sys.argv', ['vuln-check', 'CVE-2023-1234', '--verbose'])
    def test_verbose_output(self, mock_report_gen, mock_analyzer_class, mock_detector):
        """Test verbose output flag"""
        mock_system = self._create_mock_system()
        mock_detector.get_system_info.return_value = mock_system
        mock_detector.verify_requirements.return_value = []
        
        mock_analyzer = MagicMock()
        mock_result = self._create_mock_result()
        mock_analyzer.analyze_cves.return_value = [mock_result]
        mock_analyzer_class.return_value = mock_analyzer
        
        # Mock report generator
        mock_report_gen.generate_console.return_value = "Mock report"
        
        with patch('sys.stdout', new=StringIO()) as stdout:
            exit_code = main()
        
        self.assertEqual(exit_code, 0)
        output = stdout.getvalue()
        self.assertIn('Detecting system information', output)
    
    @patch('src.main.SystemDetector')
    @patch('src.main.CVEAnalyzer')
    @patch('src.main.ReportGenerator')
    @patch('sys.argv', ['vuln-check', 'CVE-2023-1234', '--format', 'json'])
    def test_json_output_format(self, mock_report_gen, mock_analyzer_class, mock_detector):
        """Test JSON output format"""
        mock_system = self._create_mock_system()
        mock_detector.get_system_info.return_value = mock_system
        mock_detector.verify_requirements.return_value = []
        
        mock_analyzer = MagicMock()
        mock_result = self._create_mock_result()
        mock_analyzer.analyze_cves.return_value = [mock_result]
        mock_analyzer_class.return_value = mock_analyzer
        
        # Mock report generator
        mock_report_gen.generate_json.return_value = '{"test": "data"}'
        
        with patch('sys.stdout', new=StringIO()) as stdout:
            exit_code = main()
        
        self.assertEqual(exit_code, 0)
        mock_report_gen.generate_json.assert_called_once()
    
    @patch('src.main.SystemDetector')
    @patch('src.main.CVEAnalyzer')
    @patch('src.main.ReportGenerator')
    @patch('sys.argv', ['vuln-check', 'CVE-2023-1234', 'CVE-2023-1234'])
    def test_duplicate_cves_removed(self, mock_report_gen, mock_analyzer_class, mock_detector):
        """Test that duplicate CVEs are removed"""
        mock_system = self._create_mock_system()
        mock_detector.get_system_info.return_value = mock_system
        mock_detector.verify_requirements.return_value = []
        
        mock_analyzer = MagicMock()
        mock_result = self._create_mock_result()
        mock_analyzer.analyze_cves.return_value = [mock_result]
        mock_analyzer_class.return_value = mock_analyzer
        
        # Mock report generator
        mock_report_gen.generate_console.return_value = "Mock report"
        
        with patch('sys.stdout', new=StringIO()):
            exit_code = main()
        
        self.assertEqual(exit_code, 0)
        # Should be called with only one CVE (duplicate removed)
        call_args = mock_analyzer.analyze_cves.call_args[0][0]
        self.assertEqual(len(call_args), 1)


if __name__ == '__main__':
    unittest.main()
