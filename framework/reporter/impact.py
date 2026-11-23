from __future__ import annotations

from typing import Any

IMPACT_TEMPLATES: dict[str, dict[str, Any]] = {
    "SQL Injection": {
        "impact": "An attacker can extract, modify, or delete arbitrary database records, potentially gaining access to sensitive user data, credentials, and business-critical information stored in the database.",
        "business_risk": "Data breach of customer PII, regulatory fines under GDPR/CCPA, reputational damage, potential for complete database compromise leading to extensive financial loss.",
        "cvss_impact": "CVSS:3.1 Confidentiality/Integrity impact is High. An unauthenticated attacker with network access can execute arbitrary SQL queries against the database.",
    },
    "Cross-Site Scripting": {
        "impact": "An attacker can execute arbitrary JavaScript in the context of the victim's browser session, allowing account takeover, data theft, session hijacking, and defacement.",
        "business_risk": "Account compromise, phishing attacks against users, theft of session tokens and CSRF tokens, reputational damage from defacement or data exfiltration.",
        "cvss_impact": "CVSS:3.1 Scope is Changed, meaning the vulnerable component impacts resources beyond its security scope. Confidentiality/Integrity impact is Low.",
    },
    "Server-Side Template Injection": {
        "impact": "An attacker can achieve Remote Code Execution (RCE) on the server by injecting template directives, leading to full server compromise, data exfiltration, and lateral movement within the infrastructure.",
        "business_risk": "Complete server compromise, access to internal networks and services, data breach of all application data, potential for supply chain compromise if the server hosts multiple applications.",
        "cvss_impact": "CVSS:3.1 Confidentiality/Integrity/Availability impact is High. The attacker can execute arbitrary code with the privileges of the web server process.",
    },
    "Open Redirect": {
        "impact": "An attacker can redirect users to arbitrary external URLs, enabling phishing attacks, malware distribution, and credential theft by making malicious links appear legitimate.",
        "business_risk": "Phishing campaigns leveraging the trusted domain, user credential theft, reputational damage, erosion of user trust in the application's domain.",
        "cvss_impact": "CVSS:3.1 This is a low-severity issue on its own but is often chained with other vulnerabilities. Scope is Changed as the redirect targets resources outside the vulnerable component.",
    },
    "SSRF": {
        "impact": "An attacker can make the server send requests to internal or external systems, enabling port scanning of internal networks, access to cloud metadata endpoints, and interaction with internal services.",
        "business_risk": "Cloud metadata credential theft (AWS/GCP/Azure), internal network reconnaissance, access to internal admin panels and databases, pivot point for deeper infrastructure compromise.",
        "cvss_impact": "CVSS:3.1 Scope is Changed when accessing internal resources. Confidentiality impact depends on accessed resource sensitivity.",
    },
    "Command Injection": {
        "impact": "An attacker can execute arbitrary operating system commands on the server, leading to complete server compromise, data theft, malware installation, and lateral movement.",
        "business_risk": "Full server takeover, data breach of all application and database data, malware or ransomware deployment, use as a pivot point for attacking internal infrastructure.",
        "cvss_impact": "CVSS:3.1 Confidentiality/Integrity/Availability impact is High. The attacker gains arbitrary code execution with the privileges of the web server.",
    },
    "Local File Inclusion": {
        "impact": "An attacker can read arbitrary files from the server's filesystem, including configuration files, source code, credentials, and sensitive data stored on disk.",
        "business_risk": "Source code disclosure revealing business logic and other vulnerabilities, credential exposure for databases and external services, configuration leakage enabling further attacks.",
        "cvss_impact": "CVSS:3.1 Confidentiality impact is High (arbitrary file read). Depending on the inclusion technique, Integrity impact may also be High if file upload/write is possible.",
    },
}

DEFAULT_IMPACT = {
    "impact": "The vulnerability allows an attacker to compromise the confidentiality, integrity, or availability of the application and its data.",
    "business_risk": "Potential data breach, financial loss, regulatory penalties, and reputational damage depending on the specific exploitation scenario.",
    "cvss_impact": "CVSS:3.1 impact varies based on the specific attack vector and the value of affected assets.",
}


def estimate_business_impact(
    vuln_type: str,
    target_url: str,
    industry: str | None = None,
    data_sensitivity: str | None = None,
    cvss_score: float = 0.0,
) -> dict[str, Any]:
    result = dict(IMPACT_TEMPLATES.get(vuln_type, DEFAULT_IMPACT))

    industry_notes = {
        "finance": "Financial institutions face heightened regulatory risk. PCI DSS compliance implications may apply.",
        "healthcare": "Healthcare applications handle PHI. HIPAA compliance and patient safety implications are critical.",
        "ecommerce": "E-commerce platforms process payment data. PCI DSS compliance and customer trust are paramount.",
        "government": "Government systems may handle classified information. National security implications may apply.",
        "technology": "SaaS/PaaS providers risk supply chain attacks affecting downstream customers.",
        "health": "Healthcare applications handle PHI. HIPAA compliance and patient safety implications are critical.",
    }
    if industry:
        note = industry_notes.get(industry.lower())
        if note:
            result["industry_risk"] = note

    sensitivity_notes = {
        "pii": "PII exposure triggers GDPR/CCPA breach notification requirements and potential fines of up to 4%% of global revenue.",
        "financial": "Financial data exposure may require PCI DSS notification and could result in direct financial fraud.",
        "phi": "PHI exposure violates HIPAA Privacy Rule with civil penalties up to $50,000 per violation.",
        "credentials": "Credential exposure enables account takeover attacks and lateral movement across systems.",
        "internal": "Internal data exposure reveals business strategy, intellectual property, or operational details.",
    }
    if data_sensitivity:
        note = sensitivity_notes.get(data_sensitivity.lower())
        if note:
            result["data_sensitivity_risk"] = note

    if cvss_score >= 9.0:
        result["severity_justification"] = "Critical severity — immediate remediation required. Exploitation likely to cause severe damage."
    elif cvss_score >= 7.0:
        result["severity_justification"] = "High severity — prompt remediation required. Exploitation may cause significant damage."
    elif cvss_score >= 4.0:
        result["severity_justification"] = "Medium severity — remediation recommended within standard development cycle."
    elif cvss_score > 0.0:
        result["severity_justification"] = "Low severity — remediation recommended but not urgent."
    else:
        result["severity_justification"] = "Informational — no immediate risk but useful for security posture improvement."

    result["target_url"] = target_url
    result["cvss_score"] = cvss_score
    if data_sensitivity:
        result["data_sensitivity"] = data_sensitivity
    if industry:
        result["industry"] = industry

    return result
