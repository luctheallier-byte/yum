"""
Report generator for CVE scan results
"""

import json
import csv
from typing import List, Optional
from datetime import datetime
from .models import ScanReport, CVEResult, CVEStatus


class ReportGenerator:
    """Generates reports in various formats"""
    
    @staticmethod
    def generate_console(report: ScanReport, show_all: bool = True) -> str:
        """Generate console-friendly text report
        
        Args:
            report: ScanReport object
            show_all: If False, only show unpatched CVEs
        
        Returns:
            Formatted text report
        """
        lines = []
        
        # Header
        lines.append("=" * 80)
        lines.append("CVE Vulnerability Status Report")
        lines.append("=" * 80)
        lines.append(f"Timestamp: {report.timestamp.strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append(f"System: {report.system}")
        lines.append("")
        
        # Summary
        lines.append("Summary:")
        lines.append("-" * 40)
        summary = report.summary
        lines.append(f"Total CVEs checked: {summary['total']}")
        
        for status, count in summary.items():
            if status != 'total':
                lines.append(f"  {status.replace('_', ' ').title()}: {count}")
        lines.append("")
        
        # Filter results if needed
        results = report.results
        if not show_all:
            results = [r for r in results if r.status != CVEStatus.PATCHED]
        
        # Detailed results
        lines.append("Detailed Results:")
        lines.append("-" * 40)
        
        if not results:
            lines.append("No CVEs to display.")
        else:
            for result in results:
                lines.append(f"\nCVE: {result.cve}")
                lines.append(f"  Status: {ReportGenerator._format_status(result.status)}")
                
                if result.severity:
                    lines.append(f"  Severity: {result.severity.value}")
                
                if result.advisory:
                    lines.append(f"  Advisory: {result.advisory}")
                
                if result.packages:
                    lines.append(f"  Packages: {', '.join(result.packages[:3])}")
                    if len(result.packages) > 3:
                        lines.append(f"           (+{len(result.packages) - 3} more)")
                
                if result.description:
                    # Truncate long descriptions
                    desc = result.description
                    if len(desc) > 100:
                        desc = desc[:97] + "..."
                    lines.append(f"  Description: {desc}")
                
                if result.error_message:
                    lines.append(f"  Error: {result.error_message}")
        
        lines.append("")
        lines.append("=" * 80)
        
        return "\n".join(lines)
    
    @staticmethod
    def generate_table(report: ScanReport, show_all: bool = True) -> str:
        """Generate a simple table format
        
        Args:
            report: ScanReport object
            show_all: If False, only show unpatched CVEs
        
        Returns:
            Formatted table
        """
        results = report.results
        if not show_all:
            results = [r for r in results if r.status != CVEStatus.PATCHED]
        
        lines = []
        
        # Header
        lines.append(f"{'CVE':<20} {'Status':<15} {'Severity':<12} {'Advisory':<20}")
        lines.append("-" * 67)
        
        # Rows
        for result in results:
            status = ReportGenerator._format_status_short(result.status)
            severity = result.severity.value if result.severity else '-'
            advisory = result.advisory or '-'
            
            lines.append(f"{result.cve:<20} {status:<15} {severity:<12} {advisory:<20}")
        
        return "\n".join(lines)
    
    @staticmethod
    def generate_json(report: ScanReport, pretty: bool = True) -> str:
        """Generate JSON report
        
        Args:
            report: ScanReport object
            pretty: Whether to format JSON with indentation
        
        Returns:
            JSON string
        """
        data = report.to_dict()
        
        if pretty:
            return json.dumps(data, indent=2)
        else:
            return json.dumps(data)
    
    @staticmethod
    def save_json(report: ScanReport, file_path: str, pretty: bool = True):
        """Save report as JSON file
        
        Args:
            report: ScanReport object
            file_path: Output file path
            pretty: Whether to format JSON with indentation
        """
        json_str = ReportGenerator.generate_json(report, pretty)
        with open(file_path, 'w') as f:
            f.write(json_str)
    
    @staticmethod
    def generate_csv(report: ScanReport) -> str:
        """Generate CSV report
        
        Args:
            report: ScanReport object
        
        Returns:
            CSV string
        """
        import io
        output = io.StringIO()
        
        fieldnames = ['CVE', 'Status', 'Severity', 'Advisory', 'Packages', 'Description']
        writer = csv.DictWriter(output, fieldnames=fieldnames)
        
        writer.writeheader()
        
        for result in report.results:
            writer.writerow({
                'CVE': result.cve,
                'Status': result.status.value,
                'Severity': result.severity.value if result.severity else '',
                'Advisory': result.advisory or '',
                'Packages': '; '.join(result.packages) if result.packages else '',
                'Description': result.description or ''
            })
        
        return output.getvalue()
    
    @staticmethod
    def save_csv(report: ScanReport, file_path: str):
        """Save report as CSV file
        
        Args:
            report: ScanReport object
            file_path: Output file path
        """
        csv_str = ReportGenerator.generate_csv(report)
        with open(file_path, 'w') as f:
            f.write(csv_str)
    
    @staticmethod
    def generate_html(report: ScanReport) -> str:
        """Generate HTML report
        
        Args:
            report: ScanReport object
        
        Returns:
            HTML string
        """
        html = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>CVE Vulnerability Status Report</title>
    <style>
        body {{
            font-family: Arial, sans-serif;
            margin: 20px;
            background-color: #f5f5f5;
        }}
        .container {{
            max-width: 1200px;
            margin: 0 auto;
            background-color: white;
            padding: 20px;
            box-shadow: 0 0 10px rgba(0,0,0,0.1);
        }}
        h1 {{
            color: #333;
            border-bottom: 2px solid #4CAF50;
            padding-bottom: 10px;
        }}
        .metadata {{
            background-color: #f9f9f9;
            padding: 15px;
            border-left: 4px solid #4CAF50;
            margin: 20px 0;
        }}
        .summary {{
            display: flex;
            gap: 20px;
            margin: 20px 0;
        }}
        .summary-box {{
            flex: 1;
            padding: 15px;
            background-color: #e8f5e9;
            border-radius: 5px;
            text-align: center;
        }}
        .summary-box h3 {{
            margin: 0;
            color: #666;
            font-size: 14px;
        }}
        .summary-box .number {{
            font-size: 32px;
            font-weight: bold;
            color: #4CAF50;
            margin: 10px 0;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin: 20px 0;
        }}
        th {{
            background-color: #4CAF50;
            color: white;
            padding: 12px;
            text-align: left;
        }}
        td {{
            padding: 10px;
            border-bottom: 1px solid #ddd;
        }}
        tr:hover {{
            background-color: #f5f5f5;
        }}
        .status {{
            padding: 4px 8px;
            border-radius: 3px;
            font-weight: bold;
            font-size: 12px;
        }}
        .status-patched {{
            background-color: #4CAF50;
            color: white;
        }}
        .status-available {{
            background-color: #FFC107;
            color: black;
        }}
        .status-not_available {{
            background-color: #FF5722;
            color: white;
        }}
        .status-not_applicable {{
            background-color: #9E9E9E;
            color: white;
        }}
        .status-unknown {{
            background-color: #607D8B;
            color: white;
        }}
        .status-error {{
            background-color: #F44336;
            color: white;
        }}
        .severity-Critical {{
            color: #D32F2F;
            font-weight: bold;
        }}
        .severity-Important {{
            color: #F57C00;
            font-weight: bold;
        }}
        .severity-Moderate {{
            color: #FBC02D;
            font-weight: bold;
        }}
        .severity-Low {{
            color: #388E3C;
        }}
    </style>
</head>
<body>
    <div class="container">
        <h1>CVE Vulnerability Status Report</h1>
        
        <div class="metadata">
            <p><strong>Generated:</strong> {report.timestamp.strftime('%Y-%m-%d %H:%M:%S')}</p>
            <p><strong>System:</strong> {report.system.os_name} {report.system.os_version} ({report.system.package_manager})</p>
        </div>
        
        <h2>Summary</h2>
        <div class="summary">
            <div class="summary-box">
                <h3>Total CVEs</h3>
                <div class="number">{report.summary['total']}</div>
            </div>
"""
        
        # Add summary boxes for each status
        summary = report.summary
        for status, count in summary.items():
            if status != 'total':
                status_label = status.replace('_', ' ').title()
                html += f"""
            <div class="summary-box">
                <h3>{status_label}</h3>
                <div class="number">{count}</div>
            </div>
"""
        
        html += """
        </div>
        
        <h2>Detailed Results</h2>
        <table>
            <thead>
                <tr>
                    <th>CVE</th>
                    <th>Status</th>
                    <th>Severity</th>
                    <th>Advisory</th>
                    <th>Packages</th>
                </tr>
            </thead>
            <tbody>
"""
        
        # Add rows for each result
        for result in report.results:
            status_class = f"status-{result.status.value}"
            severity_class = f"severity-{result.severity.value}" if result.severity else ""
            
            packages_str = ', '.join(result.packages[:2])
            if len(result.packages) > 2:
                packages_str += f" (+{len(result.packages) - 2} more)"
            
            html += f"""
                <tr>
                    <td>{result.cve}</td>
                    <td><span class="status {status_class}">{result.status.value.replace('_', ' ').upper()}</span></td>
                    <td class="{severity_class}">{result.severity.value if result.severity else '-'}</td>
                    <td>{result.advisory or '-'}</td>
                    <td>{packages_str or '-'}</td>
                </tr>
"""
        
        html += """
            </tbody>
        </table>
    </div>
</body>
</html>
"""
        
        return html
    
    @staticmethod
    def save_html(report: ScanReport, file_path: str):
        """Save report as HTML file
        
        Args:
            report: ScanReport object
            file_path: Output file path
        """
        html = ReportGenerator.generate_html(report)
        with open(file_path, 'w') as f:
            f.write(html)
    
    @staticmethod
    def _format_status(status: CVEStatus) -> str:
        """Format status for display"""
        status_symbols = {
            CVEStatus.PATCHED: "✓ PATCHED",
            CVEStatus.AVAILABLE: "! AVAILABLE",
            CVEStatus.NOT_AVAILABLE: "✗ NOT AVAILABLE",
            CVEStatus.NOT_APPLICABLE: "- NOT APPLICABLE",
            CVEStatus.UNKNOWN: "? UNKNOWN",
            CVEStatus.ERROR: "⚠ ERROR"
        }
        return status_symbols.get(status, status.value.upper())
    
    @staticmethod
    def _format_status_short(status: CVEStatus) -> str:
        """Format status in short form"""
        return status.value.replace('_', ' ').title()
