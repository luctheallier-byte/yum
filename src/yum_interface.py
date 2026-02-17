"""
Interface for interacting with yum/dnf package managers
"""

import subprocess
import re
from typing import Optional, Dict, List
from .models import SystemInfo


class YumInterface:
    """Interface for executing and parsing yum/dnf commands"""
    
    def __init__(self, system: SystemInfo, verbose: bool = False):
        """Initialize YumInterface
        
        Args:
            system: SystemInfo object containing package manager info
            verbose: Enable verbose output for debugging
        """
        self.system = system
        self.package_manager = system.package_manager
        self.verbose = verbose
    
    def get_updateinfo(self, cve: Optional[str] = None, timeout: int = 60) -> str:
        """Get updateinfo output for CVE or all updates
        
        Args:
            cve: Specific CVE to query (None for all)
            timeout: Command timeout in seconds
        
        Returns:
            Raw output from updateinfo command
        
        Raises:
            subprocess.TimeoutExpired: If command times out
            RuntimeError: If command fails
        """
        cmd = [self.package_manager, 'updateinfo']
        
        if cve:
            cmd.extend(['info', cve])
        else:
            # Different commands for yum vs dnf
            if self.package_manager == 'dnf':
                cmd.extend(['list', '--security'])
            else:
                cmd.extend(['list', 'cves', '--quiet'])
        
        if self.verbose:
            import sys
            print(f"DEBUG: Running command: {' '.join(cmd)}", file=sys.stderr)
        
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout
            )
            
            if self.verbose:
                print(f"DEBUG: Exit code: {result.returncode}", file=sys.stderr)
                if result.stderr:
                    print(f"DEBUG: Stderr: {result.stderr[:500]}", file=sys.stderr)
            
            # Check if command succeeded
            if result.returncode != 0:
                # Some versions return non-zero when no updates found
                # This is not necessarily an error
                if "command not found" in result.stderr.lower():
                    raise RuntimeError(f"{self.package_manager} command not found")
                elif "unknown command" in result.stderr.lower():
                    raise RuntimeError(
                        f"updateinfo not supported. "
                        f"Install yum-plugin-security if using yum."
                    )
            
            return result.stdout
        
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"Command timed out after {timeout} seconds")
        except FileNotFoundError:
            raise RuntimeError(f"{self.package_manager} not found")
    
    def get_cve_info(self, cve: str, timeout: int = 30) -> Optional[str]:
        """Get detailed information for a specific CVE
        
        Args:
            cve: CVE identifier
            timeout: Command timeout in seconds
        
        Returns:
            Raw output or None if CVE not found
        """
        try:
            output = self.get_updateinfo(cve, timeout)
            
            # Check if output is empty or indicates no information
            if not output.strip():
                return None
            
            # Check for common "not found" messages (both yum and dnf, multiple languages)
            not_found_indicators = [
                "updateinfo info done",
                "no matching advisories",
                "no update information",
                "notice(s) listed",  # DNF when no results
                "0 packages",  # DNF no packages
                "keine",  # German: none/no
            ]
            
            output_lower = output.lower()
            
            # For DNF, if output only contains header/footer, no actual advisory
            if self.package_manager == 'dnf':
                # DNF outputs "0 updates" or similar when nothing found
                if re.search(r'\b0\s+(updates?|notices?|advisories?|pakete)', output_lower):
                    return None
            
            # Check if output only contains warnings/metadata messages but no CVE data
            # These patterns indicate no actual CVE information
            metadata_only_patterns = [
                r'subscription management',  # Subscription warnings (English)
                r'subscription-manager',
                r'letzte prüfung',  # Last check (German)
                r'last.*check.*metadata',  # Metadata check messages
                r'nicht root',  # Not root (German)
                r'not root',
            ]
            
            # If output only contains metadata warnings and no substantive content
            if any(re.search(pattern, output_lower) for pattern in metadata_only_patterns):
                # Check if there's any actual CVE/advisory content
                has_content = any(keyword in output_lower for keyword in 
                                 ['rhsa', 'rhba', 'rhea', 'cve-', 'advisory', 'severity', 'importance'])
                if not has_content:
                    return None
            
            if any(indicator in output_lower for indicator in not_found_indicators):
                return None
            
            return output
        
        except RuntimeError:
            return None
    
    def list_all_cves(self, timeout: int = 60) -> List[str]:
        """List all CVEs with available updates
        
        Returns:
            List of CVE identifiers
        """
        try:
            output = self.get_updateinfo(None, timeout)
            
            # Parse CVE IDs from output
            cve_pattern = re.compile(r'CVE-\d{4}-\d{4,}', re.IGNORECASE)
            cves = cve_pattern.findall(output)
            
            # Normalize and deduplicate
            return list(set(cve.upper() for cve in cves))
        
        except RuntimeError:
            return []
    
    def check_package_installed(self, package_name: str) -> bool:
        """Check if a package is installed
        
        Args:
            package_name: Package name to check
        
        Returns:
            True if installed, False otherwise
        """
        try:
            result = subprocess.run(
                ['rpm', '-q', package_name],
                capture_output=True,
                text=True,
                timeout=10
            )
            return result.returncode == 0
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return False
    
    @staticmethod
    def parse_updateinfo_details(output: str) -> Dict[str, any]:
        """Parse detailed updateinfo output for a CVE
        
        Args:
            output: Raw updateinfo output
        
        Returns:
            Dictionary with parsed information
        """
        info = {
            'advisory': None,
            'severity': None,
            'type': None,
            'packages': [],
            'description': None,
            'solution': None,
            'references': []
        }
        
        if not output:
            return info
        
        # Parse different fields
        lines = output.split('\n')
        current_section = None
        description_lines = []
        solution_lines = []
        
        for line in lines:
            line_stripped = line.strip()
            
            # Match advisory ID (both RHSA and other formats)
            if any(keyword in line for keyword in ['Update ID', 'Advisory', 'ID']):
                match = re.search(r'(RHSA|RHBA|RHEA)-\d{4}:\d+', line)
                if match:
                    info['advisory'] = match.group(0)
            
            # Match severity (DNF and yum formats)
            if any(keyword in line for keyword in ['Severity', 'severity', 'Importance']):
                for sev in ['Critical', 'Important', 'Moderate', 'Low']:
                    if sev in line:
                        info['severity'] = sev
                        break
            
            # Match type (both yum and dnf)
            if 'Type' in line or 'type' in line:
                for typ in ['security', 'bugfix', 'enhancement', 'Security', 'Bugfix', 'Enhancement']:
                    if typ in line:
                        info['type'] = typ.lower()
                        break
            
            # Match packages
            if re.match(r'\s+[\w\-\.]+\.(x86_64|noarch|i686)', line):
                package = line_stripped.split()[0]
                if package not in info['packages']:
                    info['packages'].append(package)
            
            # Track sections
            if 'Description' in line and ':' in line:
                current_section = 'description'
                # Get description on same line if present
                desc_start = line.split(':', 1)[1].strip()
                if desc_start:
                    description_lines.append(desc_start)
                continue
            
            if 'Solution' in line and ':' in line:
                current_section = 'solution'
                sol_start = line.split(':', 1)[1].strip()
                if sol_start:
                    solution_lines.append(sol_start)
                continue
            
            if 'References' in line and ':' in line:
                current_section = 'references'
                continue
            
            # Collect multi-line content
            if current_section == 'description' and line_stripped:
                if not line_stripped.startswith('Solution'):
                    description_lines.append(line_stripped)
            
            if current_section == 'solution' and line_stripped:
                if not line_stripped.startswith('References'):
                    solution_lines.append(line_stripped)
            
            if current_section == 'references' and line_stripped:
                # Extract CVE references
                cve_refs = re.findall(r'CVE-\d{4}-\d{4,}', line)
                info['references'].extend(cve_refs)
        
        # Join multi-line fields
        if description_lines:
            info['description'] = ' '.join(description_lines)
        if solution_lines:
            info['solution'] = ' '.join(solution_lines)
        
        # Deduplicate references
        info['references'] = list(set(info['references']))
        
        return info
