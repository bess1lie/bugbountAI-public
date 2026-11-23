from framework.adapters.subfinder import SubfinderAdapter
from framework.adapters.dnsx import DnsxAdapter
from framework.adapters.httpx import HttpxAdapter
from framework.adapters.katana import KatanaAdapter
from framework.adapters.ffuf import FfufAdapter
from framework.adapters.sqli import SQLiAdapter
from framework.adapters.xss import XSSAdapter
from framework.adapters.ssti import SSTIAdapter
from framework.adapters.open_redirect import OpenRedirectAdapter
from framework.adapters.ssrf import SSRFAdapter
from framework.adapters.cmdi import CommandInjectionAdapter
from framework.adapters.lfi import LFIAdapter
from framework.adapters.oob import OOBDetectionAdapter

__all__ = [
    "SubfinderAdapter",
    "DnsxAdapter",
    "HttpxAdapter",
    "KatanaAdapter",
    "FfufAdapter",
    "SQLiAdapter",
    "XSSAdapter",
    "SSTIAdapter",
    "OpenRedirectAdapter",
    "SSRFAdapter",
    "CommandInjectionAdapter",
    "LFIAdapter",
    "OOBDetectionAdapter",
]
from framework.adapters.tech_router import TechAwareVulnRouter, TechnologyFingerprinter

__all__ += [
    "TechAwareVulnRouter",
    "TechnologyFingerprinter",
]
