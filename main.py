"""
Nuclei Template Engine - Vesper Module

Powerful Nuclei scanner integration with template management, scan profiles,
and automated vulnerability detection using 11,000+ community templates.

Author: Crystal Gutierrez
Version: 1.0.0
License: MIT
"""

import sys
import json
import subprocess
import os
from pathlib import Path
from typing import Dict, List, Any, Optional, Tuple, Generator
from dataclasses import dataclass, field
from enum import Enum
from datetime import datetime
import shutil

# Add Vesper desktop to path for imports
vesper_path = Path.home() / "AllProjects" / "vesper" / "desktop"
if str(vesper_path) not in sys.path:
    sys.path.insert(0, str(vesper_path))

try:
    from plugin_engine import (
        VesperPlugin, PluginMetadata, PluginType,
        HookPoint
    )
    VESPER_AVAILABLE = True
except ImportError:
    VESPER_AVAILABLE = False


class Severity(Enum):
    """Nuclei severity levels"""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"
    UNKNOWN = "unknown"


@dataclass
class NucleiResult:
    """Nuclei scan result/finding"""
    template_id: str
    template_name: str
    severity: Severity
    matched_at: str
    extracted_results: List[str] = field(default_factory=list)
    matcher_name: Optional[str] = None
    description: Optional[str] = None
    reference: Optional[List[str]] = None
    cve_ids: List[str] = field(default_factory=list)
    cwe_ids: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
    timestamp: Optional[datetime] = None

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary"""
        return {
            "template_id": self.template_id,
            "template_name": self.template_name,
            "severity": self.severity.value,
            "matched_at": self.matched_at,
            "extracted_results": self.extracted_results,
            "matcher_name": self.matcher_name,
            "description": self.description,
            "reference": self.reference,
            "cve_ids": self.cve_ids,
            "cwe_ids": self.cwe_ids,
            "tags": self.tags,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None
        }


@dataclass
class TemplateInfo:
    """Nuclei template metadata"""
    id: str
    name: str
    author: List[str]
    severity: Severity
    description: str
    tags: List[str] = field(default_factory=list)
    reference: List[str] = field(default_factory=list)
    file_path: Optional[str] = None


class TemplateManager:
    """
    Manages Nuclei templates - searching, filtering, updating.
    """

    def __init__(self, templates_dir: Optional[str] = None):
        """Initialize template manager"""
        if templates_dir:
            self.templates_dir = Path(templates_dir)
        else:
            # Try common locations
            home = Path.home()
            possible_dirs = [
                home / "nuclei-templates",
                Path("/root/nuclei-templates"),
                Path("/opt/nuclei-templates"),
            ]

            for dir_path in possible_dirs:
                try:
                    if dir_path.exists():
                        self.templates_dir = dir_path
                        break
                except (PermissionError, OSError):
                    # Skip directories we can't access
                    continue
            else:
                self.templates_dir = None

        self._template_cache = {}

    def update_templates(self) -> Tuple[bool, str]:
        """
        Update Nuclei templates to latest version.

        Returns:
            Tuple of (success: bool, message: str)
        """
        try:
            result = subprocess.run(
                ["nuclei", "-update-templates"],
                capture_output=True,
                text=True,
                timeout=300
            )

            if result.returncode == 0:
                return True, "Templates updated successfully"
            else:
                return False, f"Update failed: {result.stderr}"

        except subprocess.TimeoutExpired:
            return False, "Template update timed out"
        except FileNotFoundError:
            return False, "Nuclei not found. Install from: https://github.com/projectdiscovery/nuclei"
        except Exception as e:
            return False, f"Error updating templates: {str(e)}"

    def find_templates(self, pattern: str = None, severity: Optional[Severity] = None,
                      tags: Optional[List[str]] = None) -> List[str]:
        """
        Find template files matching criteria.

        Args:
            pattern: Template ID or name pattern
            severity: Filter by severity
            tags: Filter by tags

        Returns:
            List of template file paths
        """
        if not self.templates_dir or not self.templates_dir.exists():
            return []

        templates = []

        # Find all YAML files
        for template_file in self.templates_dir.rglob("*.yaml"):
            # Skip if pattern doesn't match
            if pattern and pattern.lower() not in template_file.stem.lower():
                continue

            templates.append(str(template_file))

        return templates

    def get_stats(self) -> Dict[str, Any]:
        """
        Get template statistics.

        Returns:
            Statistics dictionary
        """
        if not self.templates_dir or not self.templates_dir.exists():
            return {"total": 0, "directory": None}

        template_files = list(self.templates_dir.rglob("*.yaml"))

        stats = {
            "total": len(template_files),
            "directory": str(self.templates_dir),
            "by_category": {}
        }

        # Count by directory (category)
        for template_file in template_files:
            category = template_file.parent.name
            stats["by_category"][category] = stats["by_category"].get(category, 0) + 1

        return stats


# Predefined scan profiles
SCAN_PROFILES = {
    "quick": {
        "name": "Quick Scan",
        "description": "Fast scan with critical and high severity templates",
        "severities": [Severity.CRITICAL, Severity.HIGH],
        "rate_limit": 150,
        "concurrency": 25,
        "timeout": 5
    },
    "standard": {
        "name": "Standard Scan",
        "description": "Balanced scan covering critical to medium severity",
        "severities": [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM],
        "rate_limit": 100,
        "concurrency": 20,
        "timeout": 10
    },
    "thorough": {
        "name": "Thorough Scan",
        "description": "Comprehensive scan with all severity levels",
        "severities": [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW],
        "rate_limit": 50,
        "concurrency": 15,
        "timeout": 15
    },
    "cve-focused": {
        "name": "CVE Scanner",
        "description": "Scan only for known CVEs",
        "tags": ["cve"],
        "rate_limit": 100,
        "concurrency": 20,
        "timeout": 10
    },
    "web-full": {
        "name": "Full Web Scan",
        "description": "Comprehensive web application security scan",
        "tags": ["xss", "sqli", "rce", "ssrf", "lfi", "rfi", "xxe", "ssti"],
        "rate_limit": 75,
        "concurrency": 15,
        "timeout": 15
    },
    "exposed-panels": {
        "name": "Exposed Panels",
        "description": "Find exposed admin panels and dashboards",
        "tags": ["panel", "admin", "dashboard", "login"],
        "rate_limit": 150,
        "concurrency": 25,
        "timeout": 5
    },
    "misconfig": {
        "name": "Misconfigurations",
        "description": "Detect security misconfigurations",
        "tags": ["misconfig", "config", "exposure"],
        "rate_limit": 100,
        "concurrency": 20,
        "timeout": 10
    },
    "tech-detect": {
        "name": "Technology Detection",
        "description": "Identify technologies and versions",
        "tags": ["tech", "detect", "version"],
        "severities": [Severity.INFO],
        "rate_limit": 200,
        "concurrency": 30,
        "timeout": 5
    }
}


class NucleiScanner:
    """
    Nuclei scanner wrapper for running scans and parsing results.
    """

    def __init__(self, nuclei_path: str = "nuclei"):
        """Initialize Nuclei scanner"""
        self.nuclei_path = nuclei_path
        self.template_manager = TemplateManager()

        # Verify nuclei is installed
        if not shutil.which(nuclei_path):
            raise FileNotFoundError(
                "Nuclei not found. Install from: https://github.com/projectdiscovery/nuclei"
            )

    def scan(self, targets: List[str],
             severities: Optional[List[Severity]] = None,
             tags: Optional[List[str]] = None,
             templates: Optional[List[str]] = None,
             rate_limit: int = 150,
             concurrency: int = 25,
             timeout: int = 5,
             output_file: Optional[str] = None) -> Generator[NucleiResult, None, None]:
        """
        Run Nuclei scan and yield results in real-time.

        Args:
            targets: List of URLs or hosts to scan
            severities: Filter by severity levels
            tags: Filter by template tags
            templates: Specific template files to use
            rate_limit: Requests per second
            concurrency: Parallel template execution
            timeout: Request timeout in seconds
            output_file: Optional file to save results

        Yields:
            NucleiResult objects as they are found
        """
        # Build command
        cmd = [self.nuclei_path]

        # Add targets
        if len(targets) == 1:
            cmd.extend(["-u", targets[0]])
        else:
            # Create temp file for targets
            import tempfile
            with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.txt') as f:
                f.write('\n'.join(targets))
                target_file = f.name
            cmd.extend(["-l", target_file])

        # Add severity filters
        if severities:
            severity_str = ",".join([s.value for s in severities])
            cmd.extend(["-severity", severity_str])

        # Add tag filters
        if tags:
            cmd.extend(["-tags", ",".join(tags)])

        # Add specific templates
        if templates:
            for template in templates:
                cmd.extend(["-t", template])

        # Add performance options
        cmd.extend([
            "-rate-limit", str(rate_limit),
            "-concurrency", str(concurrency),
            "-timeout", str(timeout),
            "-json",  # JSON output for parsing
            "-silent"  # Suppress banner
        ])

        # Add output file if specified
        if output_file:
            cmd.extend(["-o", output_file])

        try:
            # Run nuclei
            process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1
            )

            # Parse results in real-time
            for line in process.stdout:
                if line.strip():
                    try:
                        result_data = json.loads(line)
                        result = self._parse_result(result_data)
                        if result:
                            yield result
                    except json.JSONDecodeError:
                        continue

            process.wait()

            # Clean up temp file if created
            if len(targets) > 1:
                try:
                    os.unlink(target_file)
                except:
                    pass

        except Exception as e:
            raise RuntimeError(f"Nuclei scan failed: {str(e)}")

    def scan_sync(self, targets: List[str], **kwargs) -> List[NucleiResult]:
        """
        Run synchronous scan and return all results.

        Args:
            targets: List of URLs or hosts
            **kwargs: Same as scan() method

        Returns:
            List of NucleiResult objects
        """
        results = []
        for result in self.scan(targets, **kwargs):
            results.append(result)
        return results

    def _parse_result(self, data: Dict) -> Optional[NucleiResult]:
        """Parse Nuclei JSON result"""
        try:
            info = data.get("info", {})

            # Extract severity
            severity_str = info.get("severity", "unknown").lower()
            try:
                severity = Severity(severity_str)
            except ValueError:
                severity = Severity.UNKNOWN

            # Extract CVE IDs
            cve_ids = []
            classification = info.get("classification", {})
            if "cve-id" in classification:
                cve_list = classification["cve-id"]
                if isinstance(cve_list, list):
                    cve_ids = cve_list
                elif isinstance(cve_list, str):
                    cve_ids = [cve_list]

            # Extract CWE IDs
            cwe_ids = []
            if "cwe-id" in classification:
                cwe_list = classification["cwe-id"]
                if isinstance(cwe_list, list):
                    cwe_ids = cwe_list
                elif isinstance(cwe_list, str):
                    cwe_ids = [cwe_list]

            result = NucleiResult(
                template_id=data.get("template-id", ""),
                template_name=info.get("name", "Unknown"),
                severity=severity,
                matched_at=data.get("matched-at", data.get("host", "")),
                extracted_results=data.get("extracted-results", []),
                matcher_name=data.get("matcher-name"),
                description=info.get("description"),
                reference=info.get("reference", []),
                cve_ids=cve_ids,
                cwe_ids=cwe_ids,
                tags=info.get("tags", []),
                timestamp=datetime.now()
            )

            return result

        except Exception as e:
            print(f"Error parsing result: {e}")
            return None


class ScanSession:
    """
    Manages a multi-target scan session with results aggregation.
    """

    def __init__(self):
        """Initialize scan session"""
        self.scanner = NucleiScanner()
        self.targets = []
        self.results = []
        self.start_time = None
        self.end_time = None

    def add_targets(self, targets: List[str]):
        """Add targets to scan"""
        self.targets.extend(targets)

    def add_targets_from_file(self, file_path: str):
        """Load targets from file"""
        with open(file_path, 'r') as f:
            targets = [line.strip() for line in f if line.strip()]
            self.targets.extend(targets)

    def run(self, profile: str = "standard", **kwargs) -> List[NucleiResult]:
        """
        Run scan with specified profile.

        Args:
            profile: Scan profile name (quick, standard, thorough, etc.)
            **kwargs: Override profile settings

        Returns:
            List of NucleiResult objects
        """
        if not self.targets:
            raise ValueError("No targets specified")

        # Get profile settings
        profile_settings = SCAN_PROFILES.get(profile, SCAN_PROFILES["standard"]).copy()
        profile_settings.update(kwargs)

        # Remove name and description from settings
        profile_settings.pop("name", None)
        profile_settings.pop("description", None)

        self.start_time = datetime.now()
        self.results = self.scanner.scan_sync(self.targets, **profile_settings)
        self.end_time = datetime.now()

        return self.results

    def get_summary(self) -> Dict[str, Any]:
        """Get scan summary statistics"""
        if not self.results:
            return {}

        summary = {
            "total_targets": len(self.targets),
            "findings_count": len(self.results),
            "by_severity": {},
            "unique_templates": len(set(r.template_id for r in self.results)),
            "unique_cves": len(set(cve for r in self.results for cve in r.cve_ids)),
            "duration_seconds": (self.end_time - self.start_time).total_seconds() if self.end_time else 0
        }

        # Count by severity
        for result in self.results:
            severity = result.severity.value
            summary["by_severity"][severity] = summary["by_severity"].get(severity, 0) + 1

        return summary

    def export_results(self, output_file: str, format: str = "json"):
        """
        Export results to file.

        Args:
            output_file: Output file path
            format: Export format (json, csv, markdown)
        """
        if format == "json":
            with open(output_file, 'w') as f:
                json.dump([r.to_dict() for r in self.results], f, indent=2)

        elif format == "csv":
            import csv
            with open(output_file, 'w', newline='') as f:
                writer = csv.writer(f)
                writer.writerow(["Template ID", "Name", "Severity", "Matched At", "CVEs", "CWEs"])
                for r in self.results:
                    writer.writerow([
                        r.template_id,
                        r.template_name,
                        r.severity.value,
                        r.matched_at,
                        ",".join(r.cve_ids),
                        ",".join(r.cwe_ids)
                    ])

        elif format == "markdown":
            with open(output_file, 'w') as f:
                f.write("# Nuclei Scan Results\n\n")
                f.write(f"**Total Findings:** {len(self.results)}\n\n")

                for severity in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]:
                    severity_results = [r for r in self.results if r.severity == severity]
                    if severity_results:
                        f.write(f"## {severity.value.upper()} ({len(severity_results)})\n\n")
                        for r in severity_results:
                            f.write(f"### {r.template_name}\n")
                            f.write(f"- **Template:** `{r.template_id}`\n")
                            f.write(f"- **URL:** {r.matched_at}\n")
                            if r.cve_ids:
                                f.write(f"- **CVEs:** {', '.join(r.cve_ids)}\n")
                            if r.description:
                                f.write(f"- **Description:** {r.description}\n")
                            f.write("\n")


# Vesper Plugin Integration
if VESPER_AVAILABLE:
    class NucleiEnginePlugin(VesperPlugin):
        """
        Nuclei Template Engine Module

        Powerful vulnerability scanner with 11,000+ community templates.
        Supports automated scanning, template management, and custom profiles.
        """

        METADATA = PluginMetadata(
            name="Nuclei Template Engine",
            version="1.0.0",
            description="Nuclei vulnerability scanner with template management and scan profiles",
            author="Crystal Gutierrez",
            plugin_type=PluginType.SCANNER,
            license="MIT",
            min_vesper_version="1.0.0",
            tags=["scanner", "nuclei", "templates", "vulnerability", "automation"],
        )

        def __init__(self, context):
            super().__init__(context)
            try:
                self.scanner = NucleiScanner()
                self.nuclei_available = True
            except FileNotFoundError:
                self.nuclei_available = False

        def on_load(self) -> bool:
            """Called when the module is loaded"""
            self.context.log_info(f"{self.METADATA.name} v{self.METADATA.version} loaded!")

            if not self.nuclei_available:
                self.context.log_error("Nuclei not found! Install from: https://github.com/projectdiscovery/nuclei")
                return False

            # Get template stats
            stats = self.scanner.template_manager.get_stats()
            if stats["total"] > 0:
                self.context.log_info(f"Loaded {stats['total']} Nuclei templates")
            else:
                self.context.log_info("Run update_templates() to download templates")

            return True

        def on_unload(self) -> bool:
            """Called when the module is unloaded"""
            self.context.log_info(f"{self.METADATA.name} unloaded!")
            return True

        def update_templates(self) -> bool:
            """Update Nuclei templates to latest version"""
            success, message = self.scanner.template_manager.update_templates()

            if success:
                self.context.log_info(message)
            else:
                self.context.log_error(message)

            return success

        def quick_scan(self, target: str) -> List[NucleiResult]:
            """Run quick scan on single target"""
            return self.scanner.scan_sync([target], **SCAN_PROFILES["quick"])

        def scan_targets(self, targets: List[str], profile: str = "standard") -> List[NucleiResult]:
            """Scan multiple targets with profile"""
            session = ScanSession()
            session.add_targets(targets)
            return session.run(profile=profile)


# For standalone testing
if __name__ == "__main__":
    print("Nuclei Template Engine Module - Standalone Test")
    print("=" * 60)
    print("\nThis module requires:")
    print("  1. Nuclei installed (https://github.com/projectdiscovery/nuclei)")
    print("  2. Nuclei templates downloaded")
    print("\nSee test_standalone.py for usage examples")
