"""
Unit tests for CVE input handler
"""

import unittest
import tempfile
import json
import csv
from pathlib import Path
from src.input_handler import CVEInputHandler


class TestCVEInputHandler(unittest.TestCase):
    """Test cases for CVEInputHandler"""
    
    def test_validate_cve_valid(self):
        """Test CVE validation with valid identifiers"""
        valid_cves = [
            'CVE-2023-1234',
            'CVE-2020-99999',
            'cve-2023-1234',  # lowercase
            'CVE-2023-12345',  # 5 digit number
        ]
        
        for cve in valid_cves:
            self.assertTrue(CVEInputHandler.validate_cve(cve), f"Should validate: {cve}")
    
    def test_validate_cve_invalid(self):
        """Test CVE validation with invalid identifiers"""
        invalid_cves = [
            'CVE-23-1234',      # wrong year format
            'CVE-2023-123',     # too few digits
            'INVALID',
            '2023-1234',
            '',
        ]
        
        for cve in invalid_cves:
            self.assertFalse(CVEInputHandler.validate_cve(cve), f"Should not validate: {cve}")
    
    def test_normalize_cve(self):
        """Test CVE normalization"""
        self.assertEqual(CVEInputHandler.normalize_cve('cve-2023-1234'), 'CVE-2023-1234')
        self.assertEqual(CVEInputHandler.normalize_cve('  CVE-2023-1234  '), 'CVE-2023-1234')
    
    def test_parse_cli_args(self):
        """Test parsing CVE from command line arguments"""
        args = ['CVE-2023-1234', 'CVE-2023-5678', 'invalid']
        cves = CVEInputHandler.parse_cli_args(args)
        
        self.assertEqual(len(cves), 2)
        self.assertIn('CVE-2023-1234', cves)
        self.assertIn('CVE-2023-5678', cves)
    
    def test_parse_json_file(self):
        """Test parsing CVE from JSON file"""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            json.dump({'cves': ['CVE-2023-1234', 'CVE-2023-5678']}, f)
            temp_path = f.name
        
        try:
            cves = CVEInputHandler.parse_json_file(temp_path)
            self.assertEqual(len(cves), 2)
            self.assertIn('CVE-2023-1234', cves)
        finally:
            Path(temp_path).unlink()
    
    def test_parse_json_file_array_format(self):
        """Test parsing CVE from JSON file with array format"""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False) as f:
            json.dump(['CVE-2023-1234', 'CVE-2023-5678'], f)
            temp_path = f.name
        
        try:
            cves = CVEInputHandler.parse_json_file(temp_path)
            self.assertEqual(len(cves), 2)
        finally:
            Path(temp_path).unlink()
    
    def test_parse_csv_file(self):
        """Test parsing CVE from CSV file"""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False, newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['CVE', 'Severity'])
            writer.writerow(['CVE-2023-1234', 'High'])
            writer.writerow(['CVE-2023-5678', 'Critical'])
            temp_path = f.name
        
        try:
            cves = CVEInputHandler.parse_csv_file(temp_path)
            self.assertEqual(len(cves), 2)
            self.assertIn('CVE-2023-1234', cves)
        finally:
            Path(temp_path).unlink()
    
    def test_parse_text_file(self):
        """Test parsing CVE from text file"""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as f:
            f.write('CVE-2023-1234\n')
            f.write('# Comment\n')
            f.write('CVE-2023-5678\n')
            f.write('\n')  # empty line
            temp_path = f.name
        
        try:
            cves = CVEInputHandler.parse_text_file(temp_path)
            self.assertEqual(len(cves), 2)
            self.assertIn('CVE-2023-1234', cves)
            self.assertIn('CVE-2023-5678', cves)
        finally:
            Path(temp_path).unlink()


if __name__ == '__main__':
    unittest.main()
