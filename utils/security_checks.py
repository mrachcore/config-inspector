import re


SEVERITY_POINTS = {
    "INFO": 1,
    "WARNING": 2,
    "HIGH": 4,
    "CRITICAL": 6,
}

SEVERITY_ORDER = {
    "CRITICAL": 4,
    "HIGH": 3,
    "WARNING": 2,
    "INFO": 1,
}


SECRET_KEYWORDS = [
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "private_key",
    "credential",
]

WEAK_SECRET_VALUES = [
    "123456",
    "password",
    "changeme",
    "test-token",
    "admin",
    "default",
    "example",
    "demo",
]


def _normalize(value):
    return str(value).strip().strip('"').strip("'").lower()


def _line_items(lines):
    """Create simple line dictionaries so each detector can stay readable."""
    return [{"number": index, "text": line, "lower": line.lower()} for index, line in enumerate(lines, start=1)]


def _extract_key_value(line):
    """Extract key/value pairs from common config styles."""
    patterns = [
        r"^\s*['\"]?([A-Za-z0-9_.-]+)['\"]?\s*[:=]\s*['\"]?(.*?)['\"]?\s*,?\s*$",
        r"^\s*export\s+([A-Za-z0-9_.-]+)\s*=\s*['\"]?(.*?)['\"]?\s*$",
    ]

    for pattern in patterns:
        match = re.match(pattern, line)
        if match:
            return match.group(1), match.group(2).strip()

    return None, None


def _add_finding(findings, severity, category, finding, line, matched, recommendation):
    findings.append(
        {
            "severity": severity,
            "category": category,
            "finding": finding,
            "line": line,
            "matched": matched,
            "recommendation": recommendation,
        }
    )


def detect_debug_mode(lines):
    findings = []

    for item in _line_items(lines):
        key, value = _extract_key_value(item["text"])
        if key and "debug" == key.lower() and _normalize(value) in ["true", "1", "yes", "on"]:
            _add_finding(
                findings,
                "HIGH",
                "Debug",
                "Debug mode is enabled.",
                item["number"],
                f"{key}={value}",
                "Disable debug mode outside local development or test environments.",
            )

    return findings


def detect_dev_environment(lines):
    findings = []
    dev_values = ["development", "dev", "local", "test"]

    for item in _line_items(lines):
        key, value = _extract_key_value(item["text"])
        key_lower = _normalize(key)
        value_lower = _normalize(value)

        if key_lower in ["app_env", "environment", "env", "stage"] and value_lower in dev_values:
            _add_finding(
                findings,
                "WARNING",
                "Environment",
                "Development-style environment setting detected.",
                item["number"],
                f"{key}={value}",
                "Confirm that this configuration is not used for production systems.",
            )

    return findings


def detect_secrets(lines):
    findings = []

    for item in _line_items(lines):
        key, value = _extract_key_value(item["text"])
        if not key:
            continue

        key_lower = _normalize(key)
        value_lower = _normalize(value)
        key_has_secret = any(word in key_lower for word in SECRET_KEYWORDS)
        value_is_weak = value_lower in WEAK_SECRET_VALUES or value_lower == "admin/admin"

        if key_has_secret:
            _add_finding(
                findings,
                "CRITICAL",
                "Secret",
                "Possible hardcoded secret detected.",
                item["number"],
                f"{key}={value}",
                "Move secrets to a secure secret manager or environment variable system.",
            )

        if key_has_secret and value_is_weak:
            _add_finding(
                findings,
                "CRITICAL",
                "Secret",
                "Weak or default secret value detected.",
                item["number"],
                f"{key}={value}",
                "Replace weak values with strong unique secrets and rotate exposed credentials.",
            )

    return findings


def detect_public_access(lines):
    findings = []
    public_keys = ["public", "allow_public_access", "allowpublicaccess", "expose", "open"]

    for item in _line_items(lines):
        key, value = _extract_key_value(item["text"])
        if not key:
            continue

        key_normalized = re.sub(r"[^a-z0-9]", "", key.lower())
        if key_normalized in [re.sub(r"[^a-z0-9]", "", key_name) for key_name in public_keys]:
            if _normalize(value) in ["true", "1", "yes", "on"]:
                _add_finding(
                    findings,
                    "HIGH",
                    "Exposure",
                    "Public access appears to be enabled.",
                    item["number"],
                    f"{key}={value}",
                    "Restrict public access unless it is required and protected by strong controls.",
                )

    return findings


def detect_ssl_disabled(lines):
    findings = []

    for item in _line_items(lines):
        key, value = _extract_key_value(item["text"])
        if key and key.lower() in ["ssl", "tls", "https"] and _normalize(value) in ["false", "0", "no", "off"]:
            _add_finding(
                findings,
                "HIGH",
                "Transport Security",
                "SSL, TLS, or HTTPS appears to be disabled.",
                item["number"],
                f"{key}={value}",
                "Enable encrypted transport for services that handle sensitive data.",
            )

    return findings


def detect_empty_values(lines):
    findings = []

    for item in _line_items(lines):
        key, value = _extract_key_value(item["text"])
        if key and value is not None and _normalize(value) == "":
            severity = "HIGH" if any(word in key.lower() for word in SECRET_KEYWORDS) else "INFO"
            _add_finding(
                findings,
                severity,
                "Empty Value",
                "Configuration key has an empty value.",
                item["number"],
                f"{key}=",
                "Confirm whether the empty value is intentional and provide a safe default if needed.",
            )

    return findings


def detect_missing_security_headers(content):
    findings = []
    lower_content = content.lower()
    context_words = ["server", "nginx", "apache", "http", "headers", "web", "proxy"]

    if not any(word in lower_content for word in context_words):
        return findings

    required_headers = [
        "X-Frame-Options",
        "Content-Security-Policy",
        "X-Content-Type-Options",
    ]

    for header in required_headers:
        if header.lower() not in lower_content:
            _add_finding(
                findings,
                "WARNING",
                "Security Headers",
                f"Missing recommended security header: {header}.",
                "-",
                header,
                "Add recommended security headers to reduce common browser-based attack risks.",
            )

    return findings


def run_security_checks(content, file_type):
    """Run all simple local checks against the uploaded text."""
    lines = content.splitlines()
    findings = []

    findings.extend(detect_debug_mode(lines))
    findings.extend(detect_dev_environment(lines))
    findings.extend(detect_secrets(lines))
    findings.extend(detect_public_access(lines))
    findings.extend(detect_ssl_disabled(lines))
    findings.extend(detect_empty_values(lines))
    findings.extend(detect_missing_security_headers(content))

    findings.sort(key=lambda item: SEVERITY_ORDER.get(item["severity"], 0), reverse=True)
    return findings


def calculate_risk(findings):
    """Calculate a beginner-friendly score and risk label."""
    summary = {
        "total_findings": len(findings),
        "info": 0,
        "warning": 0,
        "high": 0,
        "critical": 0,
        "score": 0,
        "risk": "Low",
    }

    for finding in findings:
        severity = finding.get("severity", "INFO")
        summary["score"] += SEVERITY_POINTS.get(severity, 0)

        if severity == "INFO":
            summary["info"] += 1
        elif severity == "WARNING":
            summary["warning"] += 1
        elif severity == "HIGH":
            summary["high"] += 1
        elif severity == "CRITICAL":
            summary["critical"] += 1

    score = summary["score"]
    if score >= 21:
        summary["risk"] = "Critical"
    elif score >= 11:
        summary["risk"] = "High"
    elif score >= 5:
        summary["risk"] = "Medium"
    else:
        summary["risk"] = "Low"

    return summary
