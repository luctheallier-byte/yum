# Vulnerability Status Checker

A command-line tool to simplify the verification of Qualys findings concerning virtual appliances based on RHEL or CentOS by checking CVE patch status.

## Overview

This tool automates the process of checking whether CVEs (Common Vulnerabilities and Exposures) have been patched on RHEL/CentOS systems. It leverages the `yum updateinfo` or `dnf updateinfo` commands to determine the status of security fixes for a list of CVEs.

**Full support for both yum (RHEL 6-7) and dnf (RHEL 8-10+)** with automatic detection and proper command handling for each package manager.

### Key Features

- ✅ **Check CVE Status**: Determine if CVEs are patched, available, or not applicable
- 💻 **Multiple Input Formats**: Support for CLI arguments, JSON, CSV, and text files
- 📊 **Multiple Output Formats**: Console, table, JSON, CSV, and HTML reports
- 🔍 **RHEL Backporting Aware**: Correctly handles RHEL's security backporting
- ⚡ **Batch Processing**: Efficiently check multiple CVEs at once
- 🎯 **Filtering**: Show only unpatched, available, or patched CVEs

## Installation

### Prerequisites

- RHEL, CentOS, Rocky Linux, or AlmaLinux system
- Python 3.8 or higher
- `yum` or `dnf` package manager
- For RHEL 6/7 with yum: `yum-plugin-security` must be installed

### Quick Install

```bash
# Clone or download the tool
cd /path/to/vulnerability-checker

# Make the script executable
chmod +x vuln-check

# Optional: Install as a Python package
pip install .

# Or create a symlink to use system-wide
sudo ln -s $(pwd)/vuln-check /usr/local/bin/vuln-check
```

### Install yum-plugin-security (RHEL 6/7 only)

```bash
sudo yum install yum-plugin-security
```

Note: RHEL 8+ uses `dnf` which has security support built-in.

## Usage

### Basic Usage

Check a single CVE:
```bash
./vuln-check CVE-2023-1234
```

Check multiple CVEs:
```bash
./vuln-check CVE-2023-1234 CVE-2023-5678 CVE-2022-0778
```

### Input from Files

JSON file:
```bash
./vuln-check --input cves.json
```

CSV file:
```bash
./vuln-check --input cves.csv
```

Text file (one CVE per line):
```bash
./vuln-check --input cves.txt
```

### Output Formats

**Table format** (concise):
```bash
./vuln-check --input cves.json --format table
```

**JSON output**:
```bash
./vuln-check --input cves.json --format json --output report.json
```

**CSV output**:
```bash
./vuln-check --input cves.json --format csv --output report.csv
```

**HTML report**:
```bash
./vuln-check --input cves.json --format html --output report.html
```

### Filtering Results

Show only unpatched CVEs:
```bash
./vuln-check --input cves.json --filter unpatched
```

Show only available updates:
```bash
./vuln-check --input cves.json --filter available
```

Show only patched CVEs:
```bash
./vuln-check --input cves.json --filter patched
```

### List All Available Updates

```bash
./vuln-check --list-all
```

### Advanced Options

```bash
# Verbose output with warnings
./vuln-check CVE-2023-1234 --verbose

# Disable progress indicator
./vuln-check --input large-cve-list.txt --no-progress

# CSV with specific column
./vuln-check --input report.csv --csv-column CVE_ID
```

## Input File Formats

### JSON Format

Option 1 (recommended):
```json
{
  "cves": [
    "CVE-2023-1234",
    "CVE-2023-5678",
    "CVE-2022-0778"
  ]
}
```

Option 2 (simple array):
```json
[
  "CVE-2023-1234",
  "CVE-2023-5678",
  "CVE-2022-0778"
]
```

### CSV Format

```csv
CVE,Description,Severity
CVE-2023-1234,OpenSSL vulnerability,High
CVE-2023-5678,Kernel vulnerability,Critical
CVE-2022-0778,Buffer overflow,Medium
```

### Text Format

```
CVE-2023-1234
CVE-2023-5678
CVE-2022-0778
# Comments are supported
```

## Understanding CVE Status

The tool reports one of the following statuses for each CVE:

- **PATCHED** ✓: The security fix is installed on the system
- **AVAILABLE** !: A security fix is available but not yet installed
- **NOT AVAILABLE** ✗: No security fix information found (see note below)
- **NOT APPLICABLE** -: The CVE does not affect installed packages
- **UNKNOWN** ?: Unable to determine status
- **ERROR** ⚠: An error occurred while checking this CVE

### Important: NOT AVAILABLE Status

**NOT AVAILABLE** means `dnf/yum updateinfo` returned no information. This happens when:

1. **The affected package is NOT INSTALLED** (most common) - `dnf/yum` only shows updates for packages currently installed on your system. Even if Red Hat has published an RHSA advisory, you won't see it if the vulnerable package isn't installed.

2. **CVE doesn't affect your RHEL version** - The vulnerability may only affect different RHEL versions

3. **No Red Hat advisory published yet** - Red Hat is still evaluating or hasn't released a patch

**Example:** CVE-2025-66200 affects `httpd`, but if Apache HTTP Server isn't installed on your system, the tool will report `NOT AVAILABLE` even though RHSA-2025:23932 exists.

**To verify:** Check Red Hat's security portal at `https://access.redhat.com/security/cve/CVE-XXXX-YYYY` to see if an advisory exists regardless of what's installed on your system.

## Important Notes

### RHEL Backporting

RHEL backports security fixes to older package versions. This means:

- Package version numbers may look outdated
- But security fixes are applied
- **Always rely on `updateinfo`** rather than version comparison

Example:
```
Package: openssl-1.0.2k-19.el7
Contains: Fix for CVE-2023-XXXXX (even though version is old)
```

This tool correctly handles backporting by using the package manager's security metadata.

### Repository Access

The tool requires:
- Active Red Hat subscription (for RHEL)
- Configured and accessible repositories
- Network connectivity to repository servers

If repositories are not accessible, the tool will show a warning.

## Examples

### Example 1: Quick Check

```bash
$ ./vuln-check CVE-2023-1234

================================================================================
CVE Vulnerability Status Report
================================================================================
Timestamp: 2026-02-17 14:30:00
System: RHEL 8.5 (dnf)

Summary:
----------------------------------------
Total CVEs checked: 1
  Patched: 1

Detailed Results:
----------------------------------------

CVE: CVE-2023-1234
  Status: ✓ PATCHED
  Severity: Important
  Advisory: RHSA-2023:1234
  Packages: openssl-1.1.1k-7.el8_6
```

### Example 2: Batch Check with HTML Report

```bash
$ ./vuln-check --input qualys-findings.json --format html --output report.html
Analyzing CVEs: 100%
Report saved to: report.html
```

### Example 3: Filter Unpatched CVEs

```bash
$ ./vuln-check --input all-cves.json --filter unpatched --format table

CVE                  Status          Severity     Advisory            
-------------------------------------------------------------------
CVE-2023-5678        AVAILABLE       Critical     RHSA-2023:5678      
CVE-2023-9999        NOT AVAILABLE   Important    -                   
```

## Troubleshooting

### "yum-plugin-security not installed"

On RHEL 6/7:
```bash
sudo yum install yum-plugin-security
```

### "Unable to access package repositories"

Check:
1. Network connectivity
2. Repository configuration in `/etc/yum.repos.d/`
3. Red Hat subscription status: `sudo subscription-manager status`
4. Repository list: `yum repolist` or `dnf repolist`

### "Command not found: yum/dnf"

This tool only works on RHEL/CentOS systems with yum or dnf package managers.

### Timeout Issues

For large CVE lists, increase timeout or run in smaller batches:
```bash
# Split large file into smaller chunks
split -l 50 large-cve-list.txt chunk-
./vuln-check --input chunk-aa --output report-1.json --format json
./vuln-check --input chunk-ab --output report-2.json --format json
```

### "Status: UNKNOWN" for all CVEs on RHEL 8+/DNF

If you're seeing `Status: UNKNOWN` for all CVEs on RHEL 8, 9, 10, or other systems using DNF, this has been fixed! The tool now correctly detects and uses DNF-specific commands.

**To diagnose issues**, run with verbose mode:
```bash
./vuln-check CVE-2023-1234 --verbose
```

This will show:
- Detected package manager (yum or dnf)
- Commands being executed  
- Raw command output for debugging

**Common causes:**
1. **No subscription/repository access**: Verify with `dnf repolist`
2. **CVE not in Red Hat database**: Some CVEs may not have RHSA advisories
3. **Outdated metadata**: Run `sudo dnf clean all && sudo dnf makecache`

**Example verbose output:**
```bash
$ ./vuln-check CVE-2024-1234 --verbose
Detecting system information...
System: RHEL 10.1 (dnf)

Checking 1 CVE(s)...

DEBUG: Running command: dnf updateinfo info CVE-2024-1234
DEBUG: Exit code: 0
```

### CVE Shows "NOT AVAILABLE" But Red Hat Advisory Exists

**Scenario:** You know Red Hat published an RHSA for a CVE, but `vuln-check` reports `NOT AVAILABLE`.

**Cause:** The affected package is **not installed** on your system. DNF/yum only show updates for packages you already have installed.

**Example:**
- CVE-2025-66200 affects `httpd` (Apache HTTP Server)
- RHSA-2025:23932 exists for RHEL 10
- But if `httpd` is not installed, `dnf updateinfo info CVE-2025-66200` returns nothing

**To verify:**
```bash
# Check if the package is installed
rpm -q httpd

# Check if an advisory exists using Red Hat's API (shows all RHEL versions)
curl -s "https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2025-66200.json" | \
  python3 -c "
import sys, json
data = json.load(sys.stdin)
# Try different field names for CVE ID
cve_id = data.get('CVE') or data.get('name') or data.get('cve') or 'CVE-2025-66200'
print(f'CVE: {cve_id}')
print(f'Severity: {data.get(\"threat_severity\", \"Unknown\")}')
print(f'Public Date: {data.get(\"public_date\", \"Unknown\")}')
print(f'\nAffected Releases WITH Fixes:')
for release in data.get('affected_release', []):
    product = release.get('product_name', 'Unknown')
    advisory = release.get('advisory', 'No advisory')
    package = release.get('package', 'Unknown')
    print(f'  {product}')
    print(f'    Advisory: {advisory}')
    print(f'    Package: {package}')
print(f'\nAffected Products WITHOUT Fixes:')
for state in data.get('package_state', []):
    product = state.get('product_name', 'Unknown')
    reason = state.get('fix_state', 'Unknown')
    print(f'  {product}: {reason}')
"

# Or simply open in a browser
xdg-open "https://access.redhat.com/security/cve/CVE-2025-66200"  # Linux
open "https://access.redhat.com/security/cve/CVE-2025-66200"      # macOS

# If you want to see the advisory anyway
dnf info httpd  # Shows available package info
```

**What this means:**
- If the package **is not installed**, your system is **not vulnerable** to this CVE
- `NOT AVAILABLE` is technically correct - the update isn't available because you don't have the package
- This is by design: `vuln-check` shows what's relevant to YOUR system, not all possible CVEs

## Architecture

The tool consists of several modules:

- **models.py**: Data structures (CVEResult, ScanReport, SystemInfo)
- **input_handler.py**: Parse CVE lists from various formats
- **system_detector.py**: Detect OS and package manager
- **yum_interface.py**: Execute and parse yum/dnf commands
- **analyzer.py**: Analyze CVE status
- **report_generator.py**: Generate reports in multiple formats
- **main.py**: CLI interface and orchestration

## Development

### Running Tests

```bash
python -m pytest tests/
```

### Code Structure

```
vulnerability-checker/
├── src/
│   ├── __init__.py
│   ├── main.py              # CLI entry point
│   ├── models.py            # Data models
│   ├── input_handler.py     # Input parsing
│   ├── system_detector.py   # System detection
│   ├── yum_interface.py     # Package manager interface
│   ├── analyzer.py          # CVE analysis
│   └── report_generator.py  # Report generation
├── tests/                   # Test suite
├── examples/                # Example files
├── vuln-check              # Main executable
├── setup.py                # Package setup
├── requirements.txt        # Dependencies
└── README.md               # This file
```

## Contributing

Contributions are welcome! Please:

1. Fork the repository
2. Create a feature branch
3. Add tests for new functionality
4. Ensure all tests pass
5. Submit a pull request

## License

[Your License Here]

## Support

For issues and questions:
- Check the troubleshooting section
- Review example usage scenarios
- Check system requirements

## Changelog

### Version 1.0.1 (2026-02-17)

- **Fixed**: DNF support for RHEL 8, 9, 10+ systems
  - Now uses correct DNF commands (`dnf updateinfo list --security`)
  - Improved parsing for DNF output format
  - Better status detection for DNF responses
- **Added**: Verbose mode debug output with `--verbose` flag
- **Added**: Unit tests for main entry point
- **Improved**: Status detection logic for both yum and dnf

### Version 1.0.0 (2026-02-17)

- Initial release
- Support for RHEL/CentOS 6, 7, 8, 9
- Multiple input/output formats
- HTML report generation
- Filtering capabilities
- Batch processing

## Credits

Developed to simplify Qualys vulnerability assessment verification on RHEL/CentOS systems.
