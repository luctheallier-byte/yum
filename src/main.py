#!/usr/bin/env python3
"""
Vulnerability Checker - Main entry point

A tool to simplify verification of Qualys findings concerning virtual appliances
based on RHEL or CentOS by checking CVE patch status.
"""

import sys
import argparse
from datetime import datetime
from pathlib import Path

from .models import ScanReport
from .system_detector import SystemDetector
from .input_handler import CVEInputHandler
from .analyzer import CVEAnalyzer
from .report_generator import ReportGenerator


def main():
    """Main entry point for the vulnerability checker"""
    
    parser = argparse.ArgumentParser(
        description='Check CVE vulnerability status on RHEL/CentOS systems',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s CVE-2023-1234 CVE-2023-5678
  %(prog)s --input cves.json
  %(prog)s --input cves.csv --output report.html --format html
  %(prog)s CVE-2023-1234 --format table
  %(prog)s --list-all
        """
    )
    
    # Input options
    parser.add_argument(
        'cves',
        nargs='*',
        help='CVE identifiers to check (e.g., CVE-2023-1234)'
    )
    
    input_group = parser.add_mutually_exclusive_group()
    input_group.add_argument(
        '-i', '--input',
        help='Input file (JSON, CSV, or text file with one CVE per line)'
    )
    input_group.add_argument(
        '--list-all',
        action='store_true',
        help='List all CVEs with available updates'
    )
    
    # Input file options
    parser.add_argument(
        '--input-type',
        choices=['json', 'csv', 'text'],
        help='Explicitly specify input file type (auto-detected by default)'
    )
    parser.add_argument(
        '--csv-column',
        help='Column name in CSV file containing CVE IDs (default: first column)'
    )
    
    # Output options
    parser.add_argument(
        '-o', '--output',
        help='Output file path (default: print to console)'
    )
    parser.add_argument(
        '-f', '--format',
        choices=['console', 'table', 'json', 'csv', 'html'],
        default='console',
        help='Output format (default: console)'
    )
    
    # Filter options
    parser.add_argument(
        '--filter',
        choices=['all', 'unpatched', 'available', 'patched'],
        default='all',
        help='Filter results (default: all)'
    )
    
    # Display options
    parser.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Show verbose output including warnings'
    )
    parser.add_argument(
        '--no-progress',
        action='store_true',
        help='Disable progress indicator'
    )
    parser.add_argument(
        '--version',
        action='version',
        version='%(prog)s 1.0.0'
    )
    
    args = parser.parse_args()
    
    try:
        # Detect system
        if args.verbose:
            print("Detecting system information...")
        
        system = SystemDetector.get_system_info()
        
        if args.verbose:
            print(f"System: {system}")
            print()
        
        # Check requirements and show warnings
        warnings = SystemDetector.verify_requirements(system)
        if warnings and args.verbose:
            for warning in warnings:
                print(warning)
            print()
        
        # Handle --list-all
        if args.list_all:
            print("Fetching list of all available CVE updates...")
            analyzer = CVEAnalyzer(system, verbose=args.verbose)
            cves = analyzer.get_available_cves()
            
            if cves:
                print(f"\nFound {len(cves)} CVEs with available updates:\n")
                for cve in sorted(cves):
                    print(f"  {cve}")
            else:
                print("\nNo CVEs with available updates found.")
            
            return 0
        
        # Get CVE list
        cve_list = []
        
        if args.input:
            # Read from file
            if args.verbose:
                print(f"Reading CVEs from: {args.input}")
            
            if args.input_type == 'csv' and args.csv_column:
                cve_list = CVEInputHandler.parse_csv_file(args.input, args.csv_column)
            else:
                cve_list = CVEInputHandler.parse_input(args.input, args.input_type)
        
        elif args.cves:
            # Parse from command line
            cve_list = CVEInputHandler.parse_cli_args(args.cves)
        
        else:
            parser.error("No CVEs specified. Provide CVEs as arguments or use --input")
        
        if not cve_list:
            print("Error: No valid CVEs to check", file=sys.stderr)
            return 1
        
        # Remove duplicates while preserving order
        seen = set()
        cve_list = [cve for cve in cve_list if not (cve in seen or seen.add(cve))]
        
        if args.verbose:
            print(f"Checking {len(cve_list)} CVE(s)...")
            print()
        
        # Analyze CVEs
        analyzer = CVEAnalyzer(system, verbose=args.verbose)
        show_progress = not args.no_progress and not args.output
        results = analyzer.analyze_cves(cve_list, show_progress=show_progress)
        
        # Create report
        report = ScanReport(
            timestamp=datetime.now(),
            system=system,
            results=results
        )
        
        # Apply filter
        if args.filter != 'all':
            from .models import CVEStatus
            
            if args.filter == 'unpatched':
                report.results = [r for r in report.results if r.status != CVEStatus.PATCHED]
            elif args.filter == 'available':
                report.results = [r for r in report.results if r.status == CVEStatus.AVAILABLE]
            elif args.filter == 'patched':
                report.results = [r for r in report.results if r.status == CVEStatus.PATCHED]
        
        # Generate output
        if args.format == 'console':
            show_all = args.filter == 'all'
            output = ReportGenerator.generate_console(report, show_all)
        elif args.format == 'table':
            show_all = args.filter == 'all'
            output = ReportGenerator.generate_table(report, show_all)
        elif args.format == 'json':
            output = ReportGenerator.generate_json(report)
        elif args.format == 'csv':
            output = ReportGenerator.generate_csv(report)
        elif args.format == 'html':
            output = ReportGenerator.generate_html(report)
        
        # Output results
        if args.output:
            # Save to file
            output_path = Path(args.output)
            
            # Use appropriate save method
            if args.format == 'json':
                ReportGenerator.save_json(report, str(output_path))
            elif args.format == 'csv':
                ReportGenerator.save_csv(report, str(output_path))
            elif args.format == 'html':
                ReportGenerator.save_html(report, str(output_path))
            else:
                # Save text output
                with open(output_path, 'w') as f:
                    f.write(output)
            
            print(f"Report saved to: {output_path}")
            
            # Also print summary to console
            if args.verbose:
                print(f"\nSummary: {report.summary}")
        else:
            # Print to console
            print(output)
        
        return 0
    
    except KeyboardInterrupt:
        print("\n\nOperation cancelled by user", file=sys.stderr)
        return 130
    
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        if args.verbose:
            import traceback
            traceback.print_exc()
        return 1


if __name__ == '__main__':
    sys.exit(main())
