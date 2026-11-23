from __future__ import annotations

import logging
import json
from typing import Any, List, Optional, Dict
from framework.ai.manager import AIManager
from framework.intelligence.models import TechnologyAssessment

logger = logging.getLogger(__name__)

class TechnologyReasoner:
    # Deterministic Knowledge Base: Technology -> (Attack Classes, Base Priority)
    TECH_MAPPING: Dict[str, Dict[str, Any]] = {
        "apache": {
            "attack_classes": ["Path Traversal", "RCE", "HTTP Request Smuggling", "Misconfiguration"],
            "priority": 0.6,
            "version_specific": {
                "2.4.49": ["Path Traversal", "RCE"],
                "2.4.50": ["Path Traversal", "RCE"],
            }
        },
        "nginx": {
            "attack_classes": ["HTTP Request Smuggling", "Misconfiguration", "Buffer Overflow"],
            "priority": 0.5,
        },
        "express": {
            "attack_classes": ["Prototype Pollution", "NoSQL Injection", "XSS"],
            "priority": 0.7,
        },
        "flask": {
            "attack_classes": ["SSTI", "XSS", "Insecure Deserialization"],
            "priority": 0.7,
        },
        "laravel": {
            "attack_classes": ["RCE", "SQL Injection", "Insecure Deserialization"],
            "priority": 0.8,
        },
        "wordpress": {
            "attack_classes": ["Plugin Vulnerabilities", "XSS", "SQL Injection", "Auth Bypass"],
            "priority": 0.8,
        },
        "drupal": {
            "attack_classes": ["RCE", "SQL Injection", "Access Control"],
            "priority": 0.8,
        },
        "nextjs": {
            "attack_classes": ["SSRF", "XSS", "Information Disclosure"],
            "priority": 0.6,
        },
        "react": {
            "attack_classes": ["XSS", "Client-side Logic Bypass"],
            "priority": 0.4,
        },
        "graphql": {
            "attack_classes": ["Introspection", "Schema Enumeration", "IDOR", "Authorization Review"],
            "priority": 0.9,
        },
        "php": {
            "attack_classes": ["LFI", "RCE", "SQL Injection"],
            "priority": 0.7,
        },
        "java": {
            "attack_classes": ["RCE", "Deserialization", "Log4Shell"],
            "priority": 0.7,
        },
        "spring boot": {
            "attack_classes": ["RCE", "Spring4Shell", "Actuator Misconfiguration"],
            "priority": 0.8,
        },
        "asp.net": {
            "attack_classes": ["RCE", "SQL Injection", "View State Deserialization"],
            "priority": 0.7,
        },
        "tomcat": {
            "attack_classes": ["RCE", "Misconfiguration"],
            "priority": 0.6,
        },
        "redis": {
            "attack_classes": ["Unauthenticated Access", "Dangerous Configuration", "Persistence Review"],
            "priority": 0.9,
        },
        "mongodb": {
            "attack_classes": ["NoSQL Injection", "Unauthenticated Access"],
            "priority": 0.8,
        },
        "postgresql": {
            "attack_classes": ["SQL Injection", "Privilege Escalation"],
            "priority": 0.7,
        },
        "mysql": {
            "attack_classes": ["SQL Injection", "Privilege Escalation"],
            "priority": 0.7,
        },
        "rabbitmq": {
            "attack_classes": ["Management Console Access", "Unauthorized Publishing"],
            "priority": 0.6,
        },
        "kafka": {
            "attack_classes": ["Unauthenticated Access", "Plaintext Communication"],
            "priority": 0.6,
        },
        "kubernetes": {
            "attack_classes": ["Kubelet API Access", "Pod Escape", "RBAC Misconfiguration"],
            "priority": 0.9,
        },
        "docker": {
            "attack_classes": ["Container Escape", "API Exposure"],
            "priority": 0.8,
        },
        "cloudflare": {
            "attack_classes": ["WAF Bypass", "Origin IP Leak"],
            "priority": 0.5,
        },
        "aws s3": {
            "attack_classes": ["Public Bucket", "ACL Misconfiguration", "Bucket Takeover"],
            "priority": 0.9,
        },
    }

    def __init__(self, ai_manager: Optional[AIManager] = None):
        self.ai = ai_manager

    async def assess(self, technology_fingerprints: List[Dict[str, Any]]) -> List[TechnologyAssessment]:
        assessments = []
        
        for fingerprint in technology_fingerprints:
            tech_name = fingerprint.get("name", "").lower()
            version = fingerprint.get("version")
            evidence = fingerprint.get("evidence", [])
            
            match = self._lookup_tech(tech_name, version)
            
            if match:
                attack_classes, base_priority, reasoning = match
                
                if version:
                    tech_data = self.TECH_MAPPING.get(tech_name, {})
                    version_specific = tech_data.get("version_specific", {}).get(version)
                    if version_specific:
                        attack_classes = version_specific
                        reasoning = f"Version {version} is specifically known for {', '.join(attack_classes)}"
                
                assessment = TechnologyAssessment(
                    detected_technology=tech_name,
                    version=version,
                    confidence=1.0,
                    supported_attack_classes=attack_classes,
                    priority_score=base_priority,
                    reasoning=reasoning,
                    evidence_references=evidence
                )
                assessments.append(assessment)
            else:
                if self.ai:
                    ai_assessment = await self._ai_reasoning(tech_name, version, evidence)
                    if ai_assessment:
                        assessments.append(ai_assessment)
                else:
                    logger.debug("Unknown technology encountered: %s", tech_name)

        return assessments

    def _lookup_tech(self, tech_name: str, version: Optional[str]) -> Optional[tuple[List[str], float, str]]:
        if tech_name in self.TECH_MAPPING:
            data = self.TECH_MAPPING[tech_name]
            return data["attack_classes"], float(data["priority"]), f"Deterministic match for {tech_name}"
        
        for key, data in self.TECH_MAPPING.items():
            if key in tech_name or tech_name in key:
                return data["attack_classes"], float(data["priority"]), f"Partial match: {tech_name} resembles {key}"
                
        return None

    async def _ai_reasoning(self, tech_name: str, version: Optional[str], evidence: List[str]) -> Optional[TechnologyAssessment]:
        prompt = (
            f"Analyze the following detected technology and suggest likely vulnerability classes. "
            f"Technology: {tech_name}. Version: {version or 'Unknown'}. Evidence: {', '.join(evidence)}. "
            f"Return a JSON object with: 'attack_classes' (list), 'priority_score' (0.0-1.0), 'reasoning' (string). "
            f"If you are not confident, return an empty object."
        )
        
        try:
            if not self.ai:
                return None
            response = await self.ai.generate(
                session_id="tech_reasoner",
                prompt_text=prompt
            )
            
            start = response.content.find('{')
            end = response.content.rfind('}') + 1
            if start == -1 or end == 0:
                return None
            
            data = json.loads(response.content[start:end])
            
            if not data:
                return None
                
            return TechnologyAssessment(
                detected_technology=tech_name,
                version=version,
                confidence=0.6,
                supported_attack_classes=data.get("attack_classes", []),
                priority_score=float(data.get("priority_score", 0.1)),
                reasoning=data.get("reasoning", "AI suggested"),
                evidence_references=evidence
            )
        except Exception as e:
            logger.debug("AI reasoning failed for %s: %s", tech_name, e)
            return None
