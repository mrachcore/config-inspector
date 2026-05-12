import configparser
import io
import json
import re
from pathlib import Path

import yaml


SUPPORTED_EXTENSIONS = {
    ".env": "env",
    ".ini": "ini",
    ".cfg": "ini",
    ".conf": "conf",
    ".json": "json",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".txt": "txt",
}


def detect_file_type(filename):
    """Return a simple file type based on the file extension."""
    suffix = Path(filename).suffix.lower()
    return SUPPORTED_EXTENSIONS.get(suffix, "unsupported")


def count_lines(content):
    """Count lines in a way that works with Windows and Linux line endings."""
    if not content:
        return 0
    return len(content.splitlines())


def parse_env(content):
    """Parse .env style KEY=VALUE lines and report invalid lines."""
    rows = []
    invalid_lines = []

    for line_number, line in enumerate(content.splitlines(), start=1):
        stripped = line.strip()

        if not stripped or stripped.startswith("#"):
            continue

        if "=" not in stripped:
            invalid_lines.append({"line": line_number, "content": line})
            continue

        key, value = stripped.split("=", 1)
        rows.append(
            {
                "line": line_number,
                "key": key.strip(),
                "value": value.strip().strip('"').strip("'"),
            }
        )

    return {"success": True, "data": rows, "invalid_lines": invalid_lines, "error": None}


def parse_json(content):
    """Validate and parse JSON content."""
    try:
        data = json.loads(content)
        return {"success": True, "data": data, "error": None}
    except json.JSONDecodeError as error:
        message = f"Invalid JSON near line {error.lineno}, column {error.colno}: {error.msg}"
        return {"success": False, "data": None, "error": message}


def parse_yaml(content):
    """Validate and parse YAML content using PyYAML."""
    try:
        data = yaml.safe_load(content)
        return {"success": True, "data": data, "error": None}
    except yaml.YAMLError as error:
        return {"success": False, "data": None, "error": f"Invalid YAML: {error}"}


def parse_ini(content):
    """Parse INI, CFG, and simple section-based CONF files."""
    parser = configparser.ConfigParser()

    try:
        parser.read_file(io.StringIO(content))
        data = {}

        for section in parser.sections():
            data[section] = {}
            for key, value in parser.items(section):
                data[section][key] = value

        return {"success": True, "data": data, "sections": parser.sections(), "error": None}
    except configparser.Error as error:
        return {"success": False, "data": None, "sections": [], "error": f"Invalid INI file: {error}"}


def parse_generic_key_value(content):
    """Find simple key=value or key: value pairs in generic text configs."""
    rows = []
    invalid_lines = []
    pattern = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*[:=]\s*(.*?)\s*$")

    for line_number, line in enumerate(content.splitlines(), start=1):
        stripped = line.strip()

        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            continue

        match = pattern.match(line)
        if match:
            rows.append(
                {
                    "line": line_number,
                    "key": match.group(1),
                    "value": match.group(2).strip().strip('"').strip("'"),
                }
            )
        else:
            invalid_lines.append({"line": line_number, "content": line})

    return {"success": True, "data": rows, "invalid_lines": invalid_lines, "error": None}


def preview_content(content, max_lines=80):
    """Return the first lines of the uploaded file for a safe preview."""
    lines = content.splitlines()
    preview = lines[:max_lines]
    hidden_count = max(0, len(lines) - max_lines)

    if hidden_count:
        preview.append(f"... {hidden_count} more lines hidden in preview ...")

    return "\n".join(preview)
