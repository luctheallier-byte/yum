"""
Input handler for CVE lists
"""

import re
import json
import csv
from typing import List, Optional
from pathlib import Path


class CVEInputHandler:
    """Handles various input formats for CVE lists"""
    
    CVE_PATTERN = re.compile(r'^CVE-\d{4}-\d{4,}$', re.IGNORECASE)
    
    @staticmethod
    def validate_cve(cve: str) -> bool:
        """Validate CVE identifier format"""
        return bool(CVEInputHandler.CVE_PATTERN.match(cve.strip()))
    
    @staticmethod
    def normalize_cve(cve: str) -> str:
        """Normalize CVE identifier to standard format"""
        return cve.strip().upper()
    
    @staticmethod
    def parse_cli_args(cve_args: List[str]) -> List[str]:
        """Parse CVE identifiers from command line arguments"""
        cves = []
        for arg in cve_args:
            normalized = CVEInputHandler.normalize_cve(arg)
            if CVEInputHandler.validate_cve(normalized):
                cves.append(normalized)
            else:
                print(f"Warning: Invalid CVE format: {arg}")
        return cves
    
    @staticmethod
    def parse_json_file(file_path: str) -> List[str]:
        """Parse CVE list from JSON file
        
        Expected format:
        {
            "cves": ["CVE-2023-1234", "CVE-2023-5678"]
        }
        or
        ["CVE-2023-1234", "CVE-2023-5678"]
        """
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"File not found: {file_path}")
        
        with open(path, 'r') as f:
            data = json.load(f)
        
        # Handle both {"cves": [...]} and [...] formats
        if isinstance(data, dict):
            cve_list = data.get('cves', [])
        elif isinstance(data, list):
            cve_list = data
        else:
            raise ValueError("Invalid JSON format. Expected list or dict with 'cves' key.")
        
        # Validate and normalize
        cves = []
        for cve in cve_list:
            normalized = CVEInputHandler.normalize_cve(cve)
            if CVEInputHandler.validate_cve(normalized):
                cves.append(normalized)
            else:
                print(f"Warning: Invalid CVE format in file: {cve}")
        
        return cves
    
    @staticmethod
    def parse_csv_file(file_path: str, column: Optional[str] = None) -> List[str]:
        """Parse CVE list from CSV file
        
        Args:
            file_path: Path to CSV file
            column: Column name containing CVE IDs (if None, uses first column)
        """
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"File not found: {file_path}")
        
        cves = []
        with open(path, 'r') as f:
            reader = csv.DictReader(f)
            
            # Determine which column to use
            if column is None:
                # Use first column
                fieldnames = reader.fieldnames
                if not fieldnames:
                    raise ValueError("CSV file is empty or has no headers")
                column = fieldnames[0]
            
            for row in reader:
                if column not in row:
                    raise ValueError(f"Column '{column}' not found in CSV")
                
                cve = row[column]
                if cve:  # Skip empty values
                    normalized = CVEInputHandler.normalize_cve(cve)
                    if CVEInputHandler.validate_cve(normalized):
                        cves.append(normalized)
                    else:
                        print(f"Warning: Invalid CVE format in CSV: {cve}")
        
        return cves
    
    @staticmethod
    def parse_text_file(file_path: str) -> List[str]:
        """Parse CVE list from plain text file (one CVE per line)"""
        path = Path(file_path)
        if not path.exists():
            raise FileNotFoundError(f"File not found: {file_path}")
        
        cves = []
        with open(path, 'r') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):  # Skip empty lines and comments
                    normalized = CVEInputHandler.normalize_cve(line)
                    if CVEInputHandler.validate_cve(normalized):
                        cves.append(normalized)
                    else:
                        print(f"Warning: Invalid CVE format in file: {line}")
        
        return cves
    
    @staticmethod
    def parse_input(input_value: str, input_type: Optional[str] = None) -> List[str]:
        """Auto-detect and parse input based on value or explicit type
        
        Args:
            input_value: File path or comma-separated CVE list
            input_type: Explicit type ('json', 'csv', 'text', or None for auto-detect)
        """
        # Check if it's a file
        path = Path(input_value)
        if path.exists():
            # Auto-detect file type
            if input_type is None:
                suffix = path.suffix.lower()
                if suffix == '.json':
                    input_type = 'json'
                elif suffix == '.csv':
                    input_type = 'csv'
                else:
                    input_type = 'text'
            
            # Parse based on type
            if input_type == 'json':
                return CVEInputHandler.parse_json_file(str(path))
            elif input_type == 'csv':
                return CVEInputHandler.parse_csv_file(str(path))
            else:
                return CVEInputHandler.parse_text_file(str(path))
        else:
            # Treat as comma-separated list
            cve_list = [cve.strip() for cve in input_value.split(',')]
            return CVEInputHandler.parse_cli_args(cve_list)
