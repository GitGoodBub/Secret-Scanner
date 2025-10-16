import os
import re
import argparse
import logging

# Logging Setup
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(levelname)s - %(message)s",
    handlers=[
        logging.FileHandler("scanner.log"),
        logging.StreamHandler()
    ]
)

# Regex Patterns
REGEX_PATTERNS = {
    "AWS Access Key": r"AKIA[0-9A-Z]{16}",
    "Private Key": r"-----BEGIN PRIVATE KEY-----[\s\S]+?-----END PRIVATE KEY-----",
    "Password Assignment": r"(password|passwd|pwd)\s*=\s*['\"].+?['\"]",
    "Token": r"['\"]?([A-Za-z0-9-_]{20,})['\"]?",
    "Google API Key": r"AIza[0-9A-Za-z\\-_]{35}"
}

# Scanner Logic 
def scan_file(filepath):
    findings = []
    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            for lineno, line in enumerate(f, start=1):
                for label, pattern in REGEX_PATTERNS.items():
                    match = re.search(pattern, line)
                    if match:
                        findings.append((filepath, lineno, label, match.group()))
    except Exception as e:
        logging.error(f"Error reading {filepath}: {e}")
    return findings

def scan_directory(directory):
    all_findings = []
    for root, _, files in os.walk(directory):
        for file in files:
            filepath = os.path.join(root, file)
            all_findings.extend(scan_file(filepath))
    return all_findings

# CLI Interface
def parse_args():
    parser = argparse.ArgumentParser(description="Scan files for hardcoded secrets.")
    parser.add_argument("path", help="Path to file or directory to scan")
    parser.add_argument("-o", "--output", help="Optional output file for report")
    return parser.parse_args()

# Main Execution
def main():
    args = parse_args()
    path = args.path

    if not os.path.exists(path):
        logging.error("Invalid path provided.")
        return

    logging.info(f"Scanning started for: {path}")
    findings = []

    if os.path.isfile(path):
        findings = scan_file(path)
    elif os.path.isdir(path):
        findings = scan_directory(path)
    else:
        logging.error("Path is neither a file nor a directory.")
        return

    if findings:
        report_lines = []
        for file, line, label, match in findings:
            entry = f"[{file}:{line}] {label} → {match}"
            print(entry)
            report_lines.append(entry)

        if args.output:
            try:
                with open(args.output, "w") as f:
                    f.write("\n".join(report_lines))
                logging.info(f"Report saved to {args.output}")
            except Exception as e:
                logging.error(f"Failed to write report: {e}")
    else:
        logging.info("No secrets found.")

if __name__ == "__main__":
    main()
