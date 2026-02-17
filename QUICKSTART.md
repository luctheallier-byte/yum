# Quick Start Guide

Get started with the Vulnerability Checker in 5 minutes!

## Step 1: Verify Prerequisites

Make sure you have:
- RHEL, CentOS, Rocky Linux, or AlmaLinux
- Python 3.8 or higher
- `yum` or `dnf` available (already installed on RHEL/CentOS)

```bash
# Check Python version
python3 --version

# Check package manager
which yum || which dnf
```

## Step 2: Install (if needed)

For RHEL 6/7 with yum, install the security plugin:
```bash
sudo yum install yum-plugin-security
```

RHEL 8+ with dnf doesn't need any additional plugins.

## Step 3: Make Executable

```bash
chmod +x vuln-check
```

## Step 4: Test with a Single CVE

```bash
./vuln-check CVE-2023-4911
```

You should see output showing the status of the CVE.

## Step 5: Try with Example Files

```bash
# Table format
./vuln-check --input examples/sample_cves.json --format table

# HTML report
./vuln-check --input examples/sample_cves.json --format html --output report.html
```

## Common Use Cases

### Check Qualys Findings

1. Export CVEs from Qualys to a text file (one per line)
2. Run: `./vuln-check --input qualys-cves.txt --format html --output qualys-report.html`

### Check Multiple CVEs Quickly

```bash
./vuln-check CVE-2023-1234 CVE-2023-5678 CVE-2022-0778
```

### Filter Only Unpatched

```bash
./vuln-check --input cves.json --filter unpatched --format table
```

### Generate JSON for Automation

```bash
./vuln-check --input cves.txt --format json --output results.json
```

## Next Steps

- Read [README.md](README.md) for complete documentation
- Check [examples/README.md](examples/README.md) for more examples
- Customize input files for your CVE lists

## Troubleshooting

**"yum-plugin-security not installed"**
```bash
sudo yum install yum-plugin-security
```

**"Unable to access repositories"**
```bash
# Check subscription (RHEL only)
sudo subscription-manager status

# List repositories
yum repolist
```

**Need verbose output?**
```bash
./vuln-check CVE-2023-1234 --verbose
```

## Getting Help

```bash
./vuln-check --help
```

That's it! You're ready to use the Vulnerability Checker.
