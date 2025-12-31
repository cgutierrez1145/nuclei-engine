"""
Standalone test for Nuclei Template Engine module

This script demonstrates how to use the Nuclei Template Engine module
with examples and usage patterns.
"""

import sys
from pathlib import Path

# Import the Nuclei Engine module
sys.path.insert(0, str(Path(__file__).parent))
from main import (
    NucleiScanner, TemplateManager, ScanSession,
    Severity, SCAN_PROFILES, NucleiResult
)


def print_section(title):
    """Print a formatted section header."""
    print("\n" + "=" * 60)
    print(f" {title}")
    print("=" * 60)


def test_installation():
    """Test Nuclei installation."""
    print_section("Nuclei Installation Check")

    try:
        scanner = NucleiScanner()
        print("✓ Nuclei is installed and accessible")

        # Get template stats
        stats = scanner.template_manager.get_stats()
        if stats["total"] > 0:
            print(f"✓ Found {stats['total']} templates")
            print(f"  Templates directory: {stats['directory']}")

            # Show top categories
            if stats["by_category"]:
                print("\n  Top categories:")
                sorted_cats = sorted(stats["by_category"].items(), key=lambda x: x[1], reverse=True)
                for cat, count in sorted_cats[:5]:
                    print(f"    - {cat}: {count} templates")
        else:
            print("⚠ No templates found. Run: nuclei -update-templates")

    except FileNotFoundError as e:
        print(f"✗ {e}")
        print("\nInstall Nuclei:")
        print("  # Using Go")
        print("  go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest")
        print("\n  # Or download binary from:")
        print("  https://github.com/projectdiscovery/nuclei/releases")


def test_scan_profiles():
    """Show available scan profiles."""
    print_section("Available Scan Profiles")

    for profile_name, profile_config in SCAN_PROFILES.items():
        print(f"\n{profile_name}:")
        print(f"  Name: {profile_config['name']}")
        print(f"  Description: {profile_config['description']}")

        if "severities" in profile_config:
            severities = [s.value for s in profile_config["severities"]]
            print(f"  Severities: {', '.join(severities)}")

        if "tags" in profile_config:
            print(f"  Tags: {', '.join(profile_config['tags'][:5])}")

        print(f"  Rate limit: {profile_config['rate_limit']} req/s")
        print(f"  Concurrency: {profile_config['concurrency']}")


def test_single_target_scan():
    """Example: Single target quick scan."""
    print_section("Single Target Scan Example")

    example = """
from main import NucleiScanner, Severity

# Create scanner
scanner = NucleiScanner()

# Quick scan on single target
results = scanner.scan_sync(
    targets=["https://example.com"],
    severities=[Severity.CRITICAL, Severity.HIGH],
    rate_limit=150,
    concurrency=25
)

# Process results
for result in results:
    print(f"[{result.severity.value.upper()}] {result.template_name}")
    print(f"  Matched at: {result.matched_at}")
    if result.cve_ids:
        print(f"  CVEs: {', '.join(result.cve_ids)}")
"""
    print(example)


def test_profile_based_scan():
    """Example: Profile-based scanning."""
    print_section("Profile-Based Scan Example")

    example = """
from main import ScanSession

# Create scan session
session = ScanSession()

# Add targets
session.add_targets([
    "https://example.com",
    "https://test.example.com",
    "https://api.example.com"
])

# Or load from file
# session.add_targets_from_file("targets.txt")

# Run with profile
results = session.run(profile="standard")

# Get summary
summary = session.get_summary()
print(f"Total findings: {summary['findings_count']}")
print(f"By severity: {summary['by_severity']}")
print(f"Unique CVEs: {summary['unique_cves']}")
print(f"Duration: {summary['duration_seconds']:.2f}s")

# Export results
session.export_results("results.json", format="json")
session.export_results("results.csv", format="csv")
session.export_results("results.md", format="markdown")
"""
    print(example)


def test_cve_focused_scan():
    """Example: CVE-focused scanning."""
    print_section("CVE-Focused Scan Example")

    example = """
from main import NucleiScanner

scanner = NucleiScanner()

# Scan only for known CVEs
results = scanner.scan_sync(
    targets=["https://example.com"],
    tags=["cve"],  # Only CVE templates
    rate_limit=100,
    concurrency=20
)

# Filter for specific CVEs
log4j_results = [r for r in results if "CVE-2021-44228" in r.cve_ids]
if log4j_results:
    print("⚠ Log4Shell detected!")
"""
    print(example)


def test_custom_templates():
    """Example: Using custom templates."""
    print_section("Custom Template Scan Example")

    example = """
from main import NucleiScanner, TemplateManager

scanner = NucleiScanner()
tm = scanner.template_manager

# Find templates by pattern
sqli_templates = tm.find_templates(pattern="sqli")
xss_templates = tm.find_templates(pattern="xss")

# Run with specific templates
results = scanner.scan_sync(
    targets=["https://example.com"],
    templates=sqli_templates[:10]  # First 10 SQLi templates
)
"""
    print(example)


def test_real_time_scanning():
    """Example: Real-time result streaming."""
    print_section("Real-Time Scanning Example")

    example = """
from main import NucleiScanner, Severity

scanner = NucleiScanner()

# Stream results as they're found
for result in scanner.scan(
    targets=["https://example.com"],
    severities=[Severity.CRITICAL, Severity.HIGH]
):
    print(f"[FOUND] {result.template_name}")
    print(f"  URL: {result.matched_at}")

    # Take immediate action on critical findings
    if result.severity == Severity.CRITICAL:
        print("  ⚠ CRITICAL - Sending alert...")
        # send_alert(result)
"""
    print(example)


def test_template_management():
    """Example: Template management."""
    print_section("Template Management Example")

    example = """
from main import TemplateManager

tm = TemplateManager()

# Update templates to latest
success, message = tm.update_templates()
print(message)

# Get statistics
stats = tm.get_stats()
print(f"Total templates: {stats['total']}")

# Find templates
wordpress_templates = tm.find_templates(pattern="wordpress")
print(f"WordPress templates: {len(wordpress_templates)}")
"""
    print(example)


def test_result_processing():
    """Example: Processing and filtering results."""
    print_section("Result Processing Example")

    example = """
from main import ScanSession, Severity

session = ScanSession()
session.add_targets(["https://example.com"])
results = session.run(profile="thorough")

# Filter by severity
critical = [r for r in results if r.severity == Severity.CRITICAL]
high = [r for r in results if r.severity == Severity.HIGH]

# Filter by CVE
cve_findings = [r for r in results if r.cve_ids]

# Filter by tag
xss_findings = [r for r in results if "xss" in r.tags]

# Group by template
from collections import defaultdict
by_template = defaultdict(list)
for r in results:
    by_template[r.template_id].append(r)

# Find duplicates (same vuln, different URLs)
duplicates = {t: urls for t, urls in by_template.items() if len(urls) > 1}
print(f"Templates with multiple matches: {len(duplicates)}")
"""
    print(example)


def test_integration_workflow():
    """Example: Complete workflow."""
    print_section("Complete Integration Workflow")

    workflow = """
from main import NucleiScanner, ScanSession, Severity

# 1. Initialize
scanner = NucleiScanner()

# 2. Update templates (optional)
# scanner.template_manager.update_templates()

# 3. Create scan session
session = ScanSession()
session.add_targets([
    "https://example.com",
    "https://api.example.com"
])

# 4. Run progressive scans
print("Running quick scan...")
quick_results = session.run(profile="quick")

if quick_results:
    print(f"⚠ Found {len(quick_results)} high-severity issues")

    # Run thorough scan if issues found
    print("Running thorough scan...")
    all_results = session.run(profile="thorough")
else:
    print("✓ No critical/high issues found")

# 5. Export results
session.export_results("nuclei_scan.json", format="json")
session.export_results("nuclei_report.md", format="markdown")

# 6. Get summary
summary = session.get_summary()
print(f"\\nScan Summary:")
print(f"  Targets: {summary['total_targets']}")
print(f"  Findings: {summary['findings_count']}")
print(f"  Critical: {summary['by_severity'].get('critical', 0)}")
print(f"  High: {summary['by_severity'].get('high', 0)}")
print(f"  Unique CVEs: {summary['unique_cves']}")
print(f"  Duration: {summary['duration_seconds']:.2f}s")
"""
    print(workflow)


def test_all_profiles():
    """Show what each profile does."""
    print_section("Profile Comparison")

    print("\nProfile Use Cases:")
    print("-" * 60)
    print("\nquick:")
    print("  When: Initial assessment, time-limited scans")
    print("  Finds: Critical & High severity only")
    print("  Speed: Fastest (150 req/s)")

    print("\nstandard:")
    print("  When: Regular security testing")
    print("  Finds: Critical, High & Medium")
    print("  Speed: Balanced (100 req/s)")

    print("\nthorough:")
    print("  When: Comprehensive audits, compliance")
    print("  Finds: All severities")
    print("  Speed: Slower but complete (50 req/s)")

    print("\ncve-focused:")
    print("  When: Checking for known vulnerabilities")
    print("  Finds: Only CVE-tagged templates")
    print("  Speed: Fast (100 req/s)")

    print("\nweb-full:")
    print("  When: Web application pentesting")
    print("  Finds: XSS, SQLi, RCE, SSRF, LFI, etc.")
    print("  Speed: Medium (75 req/s)")

    print("\nexposed-panels:")
    print("  When: Looking for admin interfaces")
    print("  Finds: Login pages, admin panels, dashboards")
    print("  Speed: Fast (150 req/s)")

    print("\nmisconfig:")
    print("  When: Security configuration review")
    print("  Finds: Misconfigurations, exposures")
    print("  Speed: Medium (100 req/s)")

    print("\ntech-detect:")
    print("  When: Technology fingerprinting")
    print("  Finds: Software versions, tech stack")
    print("  Speed: Very fast (200 req/s)")


def main():
    """Run all test demonstrations."""
    print("\n")
    print("╔" + "=" * 58 + "╗")
    print("║" + " " * 8 + "Nuclei Template Engine Module - Demo" + " " * 13 + "║")
    print("╚" + "=" * 58 + "╝")

    print("\nPowerful vulnerability scanner with 11,000+ community templates")
    print("Automated scanning, template management, and custom profiles")

    test_installation()
    test_scan_profiles()
    test_single_target_scan()
    test_profile_based_scan()
    test_cve_focused_scan()
    test_custom_templates()
    test_real_time_scanning()
    test_template_management()
    test_result_processing()
    test_integration_workflow()
    test_all_profiles()

    print("\n" + "=" * 60)
    print(" Quick Start")
    print("=" * 60)
    print("""
To use this module:

1. Install Nuclei:
   go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest

2. Download templates:
   nuclei -update-templates

3. Run a scan:
   from main import NucleiScanner

   scanner = NucleiScanner()
   results = scanner.scan_sync(
       targets=["https://example.com"],
       severities=[Severity.CRITICAL, Severity.HIGH]
   )

   for result in results:
       print(f"[{result.severity.value}] {result.template_name}")

See README.md for complete documentation.
""")

    print("=" * 60)
    print("\n✓ Test demonstration complete!")
    print("\nNote: This is a demo. To run actual scans, ensure Nuclei is installed.\n")


if __name__ == "__main__":
    main()
