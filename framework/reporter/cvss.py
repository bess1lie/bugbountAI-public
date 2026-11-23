from __future__ import annotations

CVSS_SEVERITY_MAP = {
    "critical": (9.0, 10.0),
    "high": (7.0, 8.9),
    "medium": (4.0, 6.9),
    "low": (0.1, 3.9),
    "info": (0.0, 0.0),
}

CVSS_METRICS = {
    "attack_vector": {
        "network": 0.85, "adjacent": 0.62, "local": 0.55, "physical": 0.20,
    },
    "attack_complexity": {"low": 0.77, "high": 0.44},
    "privileges_required": {"none": 0.85, "low": 0.62, "high": 0.27},
    "user_interaction": {"none": 0.85, "required": 0.62},
    "scope": {"unchanged": 1.0, "changed": 1.0},
    "confidentiality": {"high": 0.56, "low": 0.22, "none": 0.0},
    "integrity": {"high": 0.56, "low": 0.22, "none": 0.0},
    "availability": {"high": 0.56, "low": 0.22, "none": 0.0},
}

VULN_TYPE_TO_CVSS: dict[str, dict[str, str]] = {
    "SQL Injection": {
        "av": "network", "ac": "low", "pr": "none", "ui": "none",
        "s": "unchanged", "c": "high", "i": "high", "a": "none",
    },
    "SQL Injection (Error-based)": {
        "av": "network", "ac": "low", "pr": "none", "ui": "none",
        "s": "unchanged", "c": "high", "i": "high", "a": "none",
    },
    "SQL Injection (Boolean-based)": {
        "av": "network", "ac": "high", "pr": "none", "ui": "none",
        "s": "unchanged", "c": "high", "i": "high", "a": "none",
    },
    "SQL Injection (Time-based)": {
        "av": "network", "ac": "high", "pr": "none", "ui": "none",
        "s": "unchanged", "c": "high", "i": "high", "a": "none",
    },
    "SQL Injection (Blind)": {
        "av": "network", "ac": "high", "pr": "none", "ui": "none",
        "s": "unchanged", "c": "high", "i": "high", "a": "none",
    },
    "SQL Injection (Blind Time-based)": {
        "av": "network", "ac": "high", "pr": "none", "ui": "none",
        "s": "unchanged", "c": "high", "i": "high", "a": "none",
    },
    "Cross-Site Scripting (Reflected)": {
        "av": "network", "ac": "low", "pr": "none", "ui": "required",
        "s": "changed", "c": "low", "i": "low", "a": "none",
    },
    "Cross-Site Scripting": {
        "av": "network", "ac": "low", "pr": "none", "ui": "required",
        "s": "changed", "c": "low", "i": "low", "a": "none",
    },
    "Server-Side Template Injection": {
        "av": "network", "ac": "low", "pr": "none", "ui": "none",
        "s": "unchanged", "c": "high", "i": "high", "a": "high",
    },
    "Open Redirect": {
        "av": "network", "ac": "low", "pr": "none", "ui": "required",
        "s": "changed", "c": "none", "i": "none", "a": "none",
    },
    "SSRF (Cloud Metadata)": {
        "av": "network", "ac": "low", "pr": "none", "ui": "none",
        "s": "changed", "c": "high", "i": "none", "a": "none",
    },
    "SSRF (Internal Network)": {
        "av": "network", "ac": "low", "pr": "none", "ui": "none",
        "s": "changed", "c": "low", "i": "none", "a": "none",
    },
    "SSRF (DNS Rebinding)": {
        "av": "network", "ac": "high", "pr": "none", "ui": "none",
        "s": "changed", "c": "low", "i": "none", "a": "none",
    },
    "Command Injection (Time-based)": {
        "av": "network", "ac": "low", "pr": "none", "ui": "none",
        "s": "unchanged", "c": "high", "i": "high", "a": "high",
    },
    "Command Injection (Output-based)": {
        "av": "network", "ac": "low", "pr": "none", "ui": "none",
        "s": "unchanged", "c": "high", "i": "high", "a": "high",
    },
    "Command Injection (Environment Leak)": {
        "av": "network", "ac": "low", "pr": "none", "ui": "none",
        "s": "unchanged", "c": "low", "i": "low", "a": "none",
    },
    "Command Injection": {
        "av": "network", "ac": "low", "pr": "none", "ui": "none",
        "s": "unchanged", "c": "high", "i": "high", "a": "high",
    },
    "Local File Inclusion (Path Traversal)": {
        "av": "network", "ac": "low", "pr": "none", "ui": "none",
        "s": "unchanged", "c": "high", "i": "none", "a": "none",
    },
    "Local File Inclusion (Double Encoding)": {
        "av": "network", "ac": "high", "pr": "none", "ui": "none",
        "s": "unchanged", "c": "high", "i": "none", "a": "none",
    },
    "Local File Inclusion (Wrapper)": {
        "av": "network", "ac": "low", "pr": "none", "ui": "none",
        "s": "unchanged", "c": "high", "i": "high", "a": "none",
    },
    "Local File Inclusion (Configuration Disclosure)": {
        "av": "network", "ac": "low", "pr": "none", "ui": "none",
        "s": "unchanged", "c": "low", "i": "none", "a": "none",
    },
    "Local File Inclusion (Source Disclosure)": {
        "av": "network", "ac": "low", "pr": "none", "ui": "none",
        "s": "unchanged", "c": "low", "i": "none", "a": "none",
    },
    "Out-of-Band SSRF": {
        "av": "network", "ac": "low", "pr": "none", "ui": "none",
        "s": "changed", "c": "high", "i": "none", "a": "none",
    },
    "Out-of-Band XSS": {
        "av": "network", "ac": "low", "pr": "none", "ui": "required",
        "s": "changed", "c": "low", "i": "low", "a": "none",
    },
    "Out-of-Band (Time-correlated)": {
        "av": "network", "ac": "low", "pr": "none", "ui": "none",
        "s": "changed", "c": "low", "i": "low", "a": "low",
    },
    "Exposed Admin Panel": {
        "av": "network", "ac": "low", "pr": "none", "ui": "none",
        "s": "unchanged", "c": "high", "i": "high", "a": "high",
    },
    "Missing Security Headers": {
        "av": "network", "ac": "low", "pr": "none", "ui": "none",
        "s": "changed", "c": "none", "i": "none", "a": "none",
    },
    "Information Disclosure": {
        "av": "network", "ac": "low", "pr": "none", "ui": "none",
        "s": "unchanged", "c": "low", "i": "none", "a": "none",
    },
    "CORS Misconfiguration": {
        "av": "network", "ac": "low", "pr": "none", "ui": "none",
        "s": "changed", "c": "low", "i": "low", "a": "none",
    },
    "Insecure Cookie": {
        "av": "adjacent", "ac": "low", "pr": "none", "ui": "none",
        "s": "changed", "c": "low", "i": "low", "a": "none",
    },
    "JWT Algorithm Confusion": {
        "av": "network", "ac": "high", "pr": "none", "ui": "none",
        "s": "changed", "c": "high", "i": "high", "a": "none",
    },
    "GraphQL Introspection Exposed": {
        "av": "network", "ac": "low", "pr": "none", "ui": "none",
        "s": "unchanged", "c": "low", "i": "none", "a": "none",
    },
    "Debug Endpoint Exposed": {
        "av": "network", "ac": "low", "pr": "none", "ui": "none",
        "s": "unchanged", "c": "low", "i": "none", "a": "none",
    },
    "Directory Listing Enabled": {
        "av": "network", "ac": "low", "pr": "none", "ui": "none",
        "s": "unchanged", "c": "low", "i": "none", "a": "none",
    },
}

CVSS_SHORT = {
    "attack_vector": "AV",
    "attack_complexity": "AC",
    "privileges_required": "PR",
    "user_interaction": "UI",
    "scope": "S",
    "confidentiality": "C",
    "integrity": "I",
    "availability": "A",
}

CVSS_VALUES = {
    "attack_vector": {"network": "N", "adjacent": "A", "local": "L", "physical": "P"},
    "attack_complexity": {"low": "L", "high": "H"},
    "privileges_required": {"none": "N", "low": "L", "high": "H"},
    "user_interaction": {"none": "N", "required": "R"},
    "scope": {"unchanged": "U", "changed": "C"},
    "confidentiality": {"high": "H", "low": "L", "none": "N"},
    "integrity": {"high": "H", "low": "L", "none": "N"},
    "availability": {"high": "H", "low": "L", "none": "N"},
}


def _resolve_metrics(vuln_type: str, custom: dict[str, str] | None = None) -> dict[str, str]:
    base = dict(VULN_TYPE_TO_CVSS.get(vuln_type, {
        "av": "network", "ac": "low", "pr": "none", "ui": "none",
        "s": "unchanged", "c": "high", "i": "high", "a": "high",
    }))
    if custom:
        base.update(custom)
    return base


def calculate_cvss_score(
    vuln_type: str,
    confidence: float = 1.0,
    exploitability: float = 1.0,
    business_impact: float = 1.0,
    custom_metrics: dict[str, str] | None = None,
) -> tuple[float, str]:
    metrics = _resolve_metrics(vuln_type, custom_metrics)

    metric_map = {
        "av": "attack_vector", "ac": "attack_complexity",
        "pr": "privileges_required", "ui": "user_interaction",
        "s": "scope", "c": "confidentiality", "i": "integrity", "a": "availability",
    }

    vals: dict[str, float] = {}
    vector_parts: list[str] = []
    for short_key, metric_name in metric_map.items():
        raw = metrics[short_key]
        if metric_name in CVSS_METRICS:
            score_val = CVSS_METRICS[metric_name].get(raw, 1.0)
            vals[metric_name] = score_val
            metric_short = CVSS_SHORT.get(metric_name, metric_name.upper())
            val_short = CVSS_VALUES.get(metric_name, {}).get(raw, raw.upper()[:1])
            vector_parts.append(f"{metric_short}:{val_short}")

    av = vals.get("attack_vector", 0.85)
    ac = vals.get("attack_complexity", 0.77)
    pr = vals.get("privileges_required", 0.85)
    ui = vals.get("user_interaction", 0.85)
    s = vals.get("scope", 1.0)
    c = vals.get("confidentiality", 0.56)
    i_val = vals.get("integrity", 0.56)
    a = vals.get("availability", 0.56)

    exploitability_sub = 8.22 * av * ac * pr * ui

    impact = 1.0 - (1.0 - c) * (1.0 - i_val) * (1.0 - a)
    if s == 1.0:
        impact_sub = 6.42 * impact
    else:
        impact_sub = 7.52 * (impact - 0.029) - 3.25 * (impact - 0.02) ** 15

    if impact_sub <= 0:
        base_score = 0.0
    else:
        if s == 1.0:
            base_score = min(impact_sub + exploitability_sub, 10.0)
        else:
            base_score = min(1.08 * (impact_sub + exploitability_sub), 10.0)

    adjusted = base_score * (0.5 + confidence * 0.3 + exploitability * 0.2)
    adjusted = adjusted * (0.5 + business_impact * 0.5)
    adjusted = min(max(adjusted, 0.0), 10.0)

    vector_str = f"CVSS:3.1/{'/'.join(vector_parts)}"

    return round(adjusted, 1), vector_str


def get_severity_from_score(score: float) -> str:
    for severity, (low, high) in CVSS_SEVERITY_MAP.items():
        if low <= score <= high:
            return severity
    return "none"
