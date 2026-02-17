# Example Usage Guide

This directory contains example files demonstrating different input formats for the Vulnerability Checker tool.

## Files

- `sample_cves.json` - JSON format example
- `sample_cves.csv` - CSV format example with metadata
- `sample_cves.txt` - Plain text format (one CVE per line)

## Usage Examples

### Using JSON Input

```bash
./vuln-check --input examples/sample_cves.json
```

Generate HTML report:
```bash
./vuln-check --input examples/sample_cves.json --format html --output report.html
```

### Using CSV Input

```bash
./vuln-check --input examples/sample_cves.csv
```

Specify CVE column explicitly:
```bash
./vuln-check --input examples/sample_cves.csv --csv-column CVE
```

### Using Text Input

```bash
./vuln-check --input examples/sample_cves.txt
```

### Filter Examples

Show only unpatched CVEs:
```bash
./vuln-check --input examples/sample_cves.json --filter unpatched
```

Show only available updates:
```bash
./vuln-check --input examples/sample_cves.json --filter available --format table
```

### Output Format Examples

Table format:
```bash
./vuln-check --input examples/sample_cves.json --format table
```

JSON output:
```bash
./vuln-check --input examples/sample_cves.json --format json --output results.json
```

CSV export:
```bash
./vuln-check --input examples/sample_cves.json --format csv --output results.csv
```

HTML report:
```bash
./vuln-check --input examples/sample_cves.json --format html --output results.html
```

## Creating Your Own Input Files

### JSON Format

Create a file with this structure:
```json
{
  "cves": [
    "CVE-YYYY-NNNNN",
    "CVE-YYYY-NNNNN"
  ]
}
```

Or a simple array:
```json
[
  "CVE-YYYY-NNNNN",
  "CVE-YYYY-NNNNN"
]
```

### CSV Format

Create a CSV file with at least one column containing CVE IDs:
```csv
CVE,Additional,Columns,Optional
CVE-YYYY-NNNNN,data,more,data
CVE-YYYY-NNNNN,data,more,data
```

The tool will use the first column by default, or you can specify with `--csv-column`.

### Text Format

Create a plain text file with one CVE per line:
```
CVE-YYYY-NNNNN
CVE-YYYY-NNNNN
# Comments are allowed
CVE-YYYY-NNNNN
```

## Testing the Examples

If you're on a RHEL/CentOS system, you can test with the provided examples:

```bash
# Quick test
./vuln-check --input examples/sample_cves.json --format table

# Full test with HTML report
./vuln-check --input examples/sample_cves.csv --format html --output test-report.html

# Verbose output
./vuln-check --input examples/sample_cves.txt --verbose
```

Note: The actual results will depend on your system's patch status and available updates.
