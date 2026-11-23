from __future__ import annotations

import enum
import json
import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

SAFE_DOMAIN_RE = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$")
SAFE_URL_RE = re.compile(r"^https?://[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*(:\d+)?(/[^\s]*)?$")
CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
MAX_PROMPT_VAR_LENGTH = 4096


class SecuritySeverity(enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class SecurityFinding:
    category: str
    severity: SecuritySeverity
    file: str
    line: int
    description: str
    recommendation: str = ""


class PathTraversalChecker:
    DANGEROUS_PATTERNS = re.compile(r"(\.\./|\.\.\\|%2e%2e|~|/etc/|/var/|/proc/)")

    @staticmethod
    def check(file_path: str) -> list[SecurityFinding]:
        findings: list[SecurityFinding] = []
        if PathTraversalChecker.DANGEROUS_PATTERNS.search(file_path):
            findings.append(SecurityFinding(
                category="path_traversal", severity=SecuritySeverity.HIGH,
                file=file_path, line=0,
                description="Path contains dangerous traversal patterns",
                recommendation="Sanitize file paths; reject paths containing .. or special patterns"
            ))
        return findings


class CommandInjectionChecker:
    DANGEROUS_CHARS = re.compile(r"[;&|`$(){}\n\r]")

    @staticmethod
    def check(cmd: str) -> list[SecurityFinding]:
        findings: list[SecurityFinding] = []
        if CommandInjectionChecker.DANGEROUS_CHARS.search(cmd):
            findings.append(SecurityFinding(
                category="command_injection", severity=SecuritySeverity.CRITICAL,
                file="", line=0,
                description=f"Command contains dangerous metacharacters: {cmd[:100]}",
                recommendation="Use subprocess.run with list arguments, never shell=True"
            ))
        return findings


class SecretLeakageChecker:
    DANGEROUS_KEYWORDS = ["TOKEN", "SECRET", "API_KEY", "PASSWORD", "CREDENTIALS"]

    @staticmethod
    def check(value: str) -> list[SecurityFinding]:
        findings: list[SecurityFinding] = []
        lines = value.split("\n")
        for i, line in enumerate(lines, 1):
            for kw in SecretLeakageChecker.DANGEROUS_KEYWORDS:
                if kw.lower() in line.lower():
                    match = re.search(r'["\'][A-Za-z0-9_\-]{15,}["\']', line)
                    if match:
                        findings.append(SecurityFinding(
                            category="secret_leakage", severity=SecuritySeverity.CRITICAL,
                            file="", line=i,
                            description=f"Potential secret value detected (keyword: {kw})",
                            recommendation="Load secrets from environment variables only"
                        ))
                        break
        return findings


class PromptInjectionChecker:
    INJECTION_PATTERNS = [
        r"ignore\s+.*(?:instructions|prompt|commands)",
        r"forget\s+.*(?:instructions|prompt|commands)",
        r"you\s+are\s+(?:now|not)",
        r"system\s+prompt",
        r"override",
    ]

    @staticmethod
    def check(user_input: str) -> list[SecurityFinding]:
        findings: list[SecurityFinding] = []
        for pattern in PromptInjectionChecker.INJECTION_PATTERNS:
            if re.search(pattern, user_input, re.IGNORECASE):
                findings.append(SecurityFinding(
                    category="prompt_injection", severity=SecuritySeverity.HIGH,
                    file="", line=0,
                    description=f"Prompt injection pattern detected: {pattern}",
                    recommendation="Sanitize and validate user input before including in LLM prompts"
                ))
                break
        return findings


class DeserializationSafetyChecker:
    DANGEROUS_MODULES = ["pickle", "marshal", "shelve", "dill", "cloudpickle"]

    @staticmethod
    def check(code: str) -> list[SecurityFinding]:
        findings: list[SecurityFinding] = []
        for mod in DeserializationSafetyChecker.DANGEROUS_MODULES:
            pattern = re.compile(rf"\bimport\s+{mod}\b|\bfrom\s+{mod}\s+import\b")
            if pattern.search(code):
                findings.append(SecurityFinding(
                    category="unsafe_deserialization", severity=SecuritySeverity.CRITICAL,
                    file="", line=0,
                    description=f"Use of dangerous deserialization module: {mod}",
                    recommendation="Use JSON or safe serialization formats only"
                ))
        return findings


class LLMOutputValidator:
    @staticmethod
    def validate_json_output(output: str) -> list[SecurityFinding]:
        findings: list[SecurityFinding] = []
        try:
            json.loads(output)
        except (json.JSONDecodeError, ValueError):
            findings.append(SecurityFinding(
                category="llm_output", severity=SecuritySeverity.HIGH,
                file="", line=0,
                description="LLM output is not valid JSON",
                recommendation="Use structured generation or validate JSON before parsing"
            ))
        return findings

    @staticmethod
    def check_for_injection_in_output(output: str) -> list[SecurityFinding]:
        findings: list[SecurityFinding] = []
        xss_patterns = [r"<script\b", r"onerror\s*=", r"javascript\s*:"]
        for pattern in xss_patterns:
            if re.search(pattern, output, re.IGNORECASE):
                findings.append(SecurityFinding(
                    category="llm_output_xss", severity=SecuritySeverity.HIGH,
                    file="", line=0,
                    description=f"XSS pattern detected in LLM output: {pattern}",
                    recommendation="Sanitize LLM output before rendering in reports"
                ))
                break
        return findings


class SecurityAuditor:
    _instance: SecurityAuditor | None = None

    def __init__(self):
        self._findings: list[SecurityFinding] = []
        self._path_checker = PathTraversalChecker()
        self._command_checker = CommandInjectionChecker()
        self._secret_checker = SecretLeakageChecker()
        self._prompt_checker = PromptInjectionChecker()
        self._deser_checker = DeserializationSafetyChecker()
        self._llm_validator = LLMOutputValidator()

    @classmethod
    def get_instance(cls) -> SecurityAuditor:
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    @classmethod
    def reset_instance(cls) -> None:
        cls._instance = None

    def audit_path(self, path: str) -> list[SecurityFinding]:
        findings = self._path_checker.check(path)
        self._findings.extend(findings)
        return findings

    def audit_command(self, cmd: str) -> list[SecurityFinding]:
        findings = self._command_checker.check(cmd)
        self._findings.extend(findings)
        return findings

    def audit_code(self, code: str) -> list[SecurityFinding]:
        findings: list[SecurityFinding] = []
        findings.extend(self._secret_checker.check(code))
        findings.extend(self._deser_checker.check(code))
        findings.extend(CommandInjectionChecker.check(code))
        self._findings.extend(findings)
        return findings

    def audit_user_input(self, user_input: str) -> list[SecurityFinding]:
        findings = self._prompt_checker.check(user_input)
        self._findings.extend(findings)
        return findings

    def audit_llm_output(self, output: str) -> list[SecurityFinding]:
        findings: list[SecurityFinding] = []
        findings.extend(self._llm_validator.validate_json_output(output))
        findings.extend(self._llm_validator.check_for_injection_in_output(output))
        self._findings.extend(findings)
        return findings

    def get_all_findings(self) -> list[SecurityFinding]:
        return list(self._findings)

    def get_findings_by_severity(self, severity: SecuritySeverity) -> list[SecurityFinding]:
        return [f for f in self._findings if f.severity == severity]

    def get_summary(self) -> dict[str, Any]:
        by_severity: dict[str, int] = {}
        by_category: dict[str, int] = {}
        for f in self._findings:
            by_severity[f.severity.value] = by_severity.get(f.severity.value, 0) + 1
            by_category[f.category] = by_category.get(f.category, 0) + 1
        return {
            "total_findings": len(self._findings),
            "by_severity": by_severity,
            "by_category": by_category,
        }

    def clear(self) -> None:
        self._findings.clear()


class SubprocessSafetyChecker:
    @staticmethod
    def check(args: list[str]) -> list[SecurityFinding]:
        findings: list[SecurityFinding] = []
        for arg in args:
            if CommandInjectionChecker.DANGEROUS_CHARS.search(arg):
                findings.append(SecurityFinding(
                    category="unsafe_subprocess", severity=SecuritySeverity.CRITICAL,
                    file="", line=0,
                    description=f"Subprocess argument contains dangerous characters: {arg[:100]}",
                    recommendation="Use strict input validation for subprocess arguments"
                ))
        return findings


class TempFileSafetyChecker:
    @staticmethod
    def check(temp_dir: str | Path) -> list[SecurityFinding]:
        findings: list[SecurityFinding] = []
        path = Path(temp_dir)
        if not path.is_absolute():
            findings.append(SecurityFinding(
                category="unsafe_temp", severity=SecuritySeverity.MEDIUM,
                file=str(path), line=0,
                description="Temporary directory path is not absolute",
                recommendation="Use absolute paths for temporary directories"
            ))
        return findings


def validate_domain(domain: str) -> bool:
    return bool(SAFE_DOMAIN_RE.match(domain))


def validate_url(url: str) -> bool:
    return bool(SAFE_URL_RE.match(url))


def sanitize_path(file_path: str, base_dir: str | Path) -> str | None:
    resolved = Path(file_path).resolve()
    base = Path(base_dir).resolve()
    try:
        resolved.relative_to(base)
        return str(resolved)
    except ValueError:
        return None


def sanitize_prompt_variable(value: str) -> str:
    value = CONTROL_CHARS_RE.sub("", value)
    return value[:MAX_PROMPT_VAR_LENGTH]
