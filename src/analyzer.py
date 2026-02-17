"""
CVE status analyzer
"""

from typing import List
from .models import CVEResult, CVEStatus, Severity, SystemInfo
from .yum_interface import YumInterface


class CVEAnalyzer:
    """Analyzes CVE status using yum/dnf updateinfo"""
    
    def __init__(self, system: SystemInfo, verbose: bool = False):
        """Initialize CVEAnalyzer
        
        Args:
            system: SystemInfo object
            verbose: Enable verbose output for debugging
        """
        self.system = system
        self.yum = YumInterface(system, verbose=verbose)
        self._cache = {}  # Cache for updateinfo results
        self.verbose = verbose
    
    def analyze_cve(self, cve: str) -> CVEResult:
        """Analyze a single CVE
        
        Args:
            cve: CVE identifier
        
        Returns:
            CVEResult object with status and details
        """
        # Check cache first
        if cve in self._cache:
            return self._cache[cve]
        
        try:
            # Get updateinfo for this CVE
            output = self.yum.get_cve_info(cve)
            
            if self.verbose and output:
                import sys
                print(f"\nDEBUG: Raw output for {cve} ({len(output)} chars):", file=sys.stderr)
                # Show more output for debugging
                if len(output) > 1000:
                    print(f"{output[:1000]}\n... [truncated, showing first 1000 chars] ...", file=sys.stderr)
                else:
                    print(output, file=sys.stderr)
                print("DEBUG: --- End raw output ---\n", file=sys.stderr)
            
            if output is None:
                # No information available - provide helpful description
                description = (
                    f"No information returned by {self.system.package_manager} for {cve}. "
                    f"This typically means: (1) The affected package is NOT INSTALLED on this system "
                    f"({self.system.package_manager} only shows updates for installed packages), "
                    f"(2) CVE doesn't affect RHEL {self.system.os_version}, or "
                    f"(3) Red Hat hasn't released an advisory yet. "
                    f"To verify if an advisory exists, check Red Hat Security Data API or visit "
                    f"https://access.redhat.com/security/cve/{cve} in a web browser."
                )
                result = CVEResult(
                    cve=cve,
                    status=CVEStatus.NOT_AVAILABLE,
                    description=description
                )
            else:
                # Parse the output
                info = YumInterface.parse_updateinfo_details(output)
                
                # Determine status based on available information
                status = self._determine_status(output, info)
                
                # Map severity
                severity = self._map_severity(info.get('severity'))
                
                # Add helpful description for UNKNOWN status
                description = info.get('description')
                if status == CVEStatus.UNKNOWN and not description:
                    description = (
                        f"Unable to determine status from dnf/yum output. "
                        f"The CVE was found in the database but the response format was unexpected. "
                        f"Run with --verbose to see raw output and report this as a bug."
                    )
                
                result = CVEResult(
                    cve=cve,
                    status=status,
                    advisory=info.get('advisory'),
                    packages=info.get('packages', []),
                    severity=severity,
                    description=description
                )
                
                if self.verbose:
                    import sys
                    print(f"DEBUG: Determined status={status.value}, advisory={info.get('advisory')}, packages={info.get('packages')}", file=sys.stderr)
            
            # Cache the result
            self._cache[cve] = result
            return result
        
        except Exception as e:
            # Return error result
            return CVEResult(
                cve=cve,
                status=CVEStatus.ERROR,
                error_message=str(e)
            )
    
    def analyze_cves(self, cves: List[str], show_progress: bool = False) -> List[CVEResult]:
        """Analyze multiple CVEs
        
        Args:
            cves: List of CVE identifiers
            show_progress: Whether to show progress output
        
        Returns:
            List of CVEResult objects
        """
        results = []
        total = len(cves)
        
        for i, cve in enumerate(cves, 1):
            if show_progress:
                print(f"Analyzing {i}/{total}: {cve}...", end='\r')
            
            result = self.analyze_cve(cve)
            results.append(result)
        
        if show_progress:
            print()  # New line after progress
        
        return results
    
    def _determine_status(self, raw_output: str, parsed_info: dict) -> CVEStatus:
        """Determine CVE status from updateinfo output
        
        Args:
            raw_output: Raw command output
            parsed_info: Parsed information dictionary
        
        Returns:
            CVEStatus enum value
        """
        output_lower = raw_output.lower()
        
        # Check for indicators that update is already installed/patched
        installed_indicators = [
            'installed packages',
            'already installed',
            'up to date',
            'installed errata',
            'security notice(s) installed',  # DNF format
        ]
        
        if any(indicator in output_lower for indicator in installed_indicators):
            return CVEStatus.PATCHED
        
        # Check for indicators that update is available but not installed
        available_indicators = [
            'available packages',
            'available updates',
            'update will be installed',
            'available errata',
            'security notice(s) available',  # DNF format
            'updateinfo info',  # DNF shows this header when advisory exists
            parsed_info.get('advisory') is not None
        ]
        
        if any(indicator if isinstance(indicator, bool) else indicator in output_lower 
               for indicator in available_indicators):
            return CVEStatus.AVAILABLE
        
        # If we have package information, it's likely available
        if parsed_info.get('packages'):
            return CVEStatus.AVAILABLE
        
        # If we have an advisory but no clear status, assume available
        if parsed_info.get('advisory'):
            return CVEStatus.AVAILABLE
        
        # DNF might just show CVE info without clear available/installed indicators
        # Check if output has substantive content (more than just headers)
        lines = [l.strip() for l in raw_output.split('\n') if l.strip()]
        if len(lines) > 3:  # More than just headers
            # Has content but no clear status - check for update information
            if any(keyword in output_lower for keyword in ['update', 'package', 'fix', 'patch', 'version']):
                return CVEStatus.AVAILABLE
        
        # Check for "not applicable" indicators
        not_applicable_indicators = [
            'does not affect',
            'not affected',
            'not vulnerable'
        ]
        
        if any(indicator in output_lower for indicator in not_applicable_indicators):
            return CVEStatus.NOT_APPLICABLE
        
        # Default to unknown if we can't determine
        return CVEStatus.UNKNOWN
    
    def _map_severity(self, severity_str: str) -> Severity:
        """Map severity string to Severity enum
        
        Args:
            severity_str: Severity string from updateinfo
        
        Returns:
            Severity enum value
        """
        if not severity_str:
            return Severity.UNKNOWN
        
        severity_str = severity_str.strip().title()
        
        try:
            return Severity(severity_str)
        except ValueError:
            return Severity.UNKNOWN
    
    def get_available_cves(self) -> List[str]:
        """Get list of all CVEs with available updates
        
        Returns:
            List of CVE identifiers
        """
        return self.yum.list_all_cves()
    
    def clear_cache(self):
        """Clear the analysis cache"""
        self._cache.clear()
