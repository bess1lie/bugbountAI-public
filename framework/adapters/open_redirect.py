from __future__ import annotations

import logging
import urllib.parse
from typing import Any

from framework.adapters.vuln_base import VulnTestAdapter, VulnTestResult
from framework.governance.egress_guard import EgressBlocked
from framework.governance.request_guard import OutOfScopeError, guarded_httpx_client

logger = logging.getLogger(__name__)

OPEN_REDIRECT_PAYLOADS = [
    "//google.com",
    "https://google.com",
    "//bing.com",
    "https://bing.com",
    "/%2fgoogle.com",
    "/%2fbing.com",
    "\\/google.com",
    "\\/bing.com",
    "\\u002f\\u002fgoogle.com",
    "\\u002f\\u002fbing.com",
]

REDIRECT_PARAMS = [
    "url", "redirect", "next", "destination", "return", "return_to", 
    "target", "go", "out", "link", "path", "uri", "redirect_uri",
    "redirect_url", "continue", "callback", "referer", "referrer",
    "back", "to", "view", "dest", "endpoint", "proxy", "fetch", "src"
]

class OpenRedirectAdapter(VulnTestAdapter):
    capability_id = "open_redirect_detection"
    tool_name = "open_redirect"
    description = "Open Redirect detection via common redirect parameter testing"

    def _run_tests(self, target: str, timeout: int = 120, **kwargs: Any) -> list[VulnTestResult]:
        results: list[VulnTestResult] = []
        params = self._get_params_dict(target)
        test_params = [k for k in params if k.lower() in REDIRECT_PARAMS]

        if not test_params:
            test_params = list(params.keys())[:3]

        for param_name in test_params:
            logger.info("OpenRedirect: testing parameter %s on %s", param_name, target)
            result = self._test_redirect(target, param_name)
            if result:
                results.append(result)

        return results

    def _run_passive_tests(self, target: str, artifacts: list[dict[str, Any]], timeout: int = 120) -> list[VulnTestResult]:
        results: list[VulnTestResult] = []
        for artifact in artifacts:
            headers = artifact.get("headers", {})
            location = headers.get("location", "")
            if location:
                parsed_location = urllib.parse.urlparse(location)
                if parsed_location.netloc and parsed_location.netloc != urllib.parse.urlparse(target).netloc:
                    results.append(VulnTestResult(
                        vulnerable=True,
                        vulnerability_type="Open Redirect",
                        payload="N/A (Passive)",
                        parameter="header:location",
                        evidence=[{
                            "type": "redirect_header_detected",
                            "location": location,
                            "target_netloc": urllib.parse.urlparse(target).netloc,
                            "redirect_netloc": parsed_location.netloc,
                        }],
                        confidence=0.8,
                        severity="medium",
                        request="Passive Analysis",
                        response=f"Location: {location}",
                        status_code=artifact.get("status_code", 200),
                    ))
                    break
        return results

    def _extract_params(self, target: str) -> dict[str, str]:
        return super()._extract_params(target, fallback={"url": "http://example.com"}, param_filter=REDIRECT_PARAMS)

    def _build_test_url(self, base_url: str, param_name: str, payload: str) -> str:
        parsed = urllib.parse.urlparse(base_url)
        current = dict(urllib.parse.parse_qsl(parsed.query))
        if not current:
            current = {param_name: "http://example.com"}
        current[param_name] = payload
        new_query = urllib.parse.urlencode(current)
        return f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{new_query}"

    def _test_redirect(self, target: str, param_name: str) -> VulnTestResult | None:
        for payload in OPEN_REDIRECT_PAYLOADS:
            test_url = self._build_test_url(target, param_name, payload)
            try:
                # A guarded client validates the target URL (and every redirect
                # hop) before sending.  Redirect following is disabled because
                # only the Location header is needed for the verdict: an
                # external redirect destination must never be contacted.
                with guarded_httpx_client(
                    timeout=self._timeout, follow_redirects=False
                ) as client:
                    resp = client.get(test_url, headers={"User-Agent": "Mozilla/5.0"})
                status = resp.status_code
                location = resp.headers.get("location", "")

                if status in (301, 302, 303, 307, 308) and location:
                    parsed_loc = urllib.parse.urlparse(location)
                    parsed_target = urllib.parse.urlparse(target)

                    # If the location is an absolute URL to a different netloc
                    if parsed_loc.netloc and parsed_loc.netloc != parsed_target.netloc:
                        curl = self._build_curl_command(test_url)
                        return VulnTestResult(
                            vulnerable=True,
                            vulnerability_type="Open Redirect",
                            payload=payload,
                            parameter=param_name,
                            evidence=[{
                                "type": "redirect_detected",
                                "location": location,
                                "target_netloc": parsed_target.netloc,
                                "redirect_netloc": parsed_loc.netloc,
                            }],
                            confidence=0.9,
                            severity="medium",
                            request=f"GET {test_url}",
                            response=f"Status: {status}\nLocation: {location}",
                            status_code=status,
                            curl_command=curl,
                        )
            except (OutOfScopeError, EgressBlocked) as e:
                logger.info("OpenRedirect: request refused by egress guard: %s", e)
                return None
            except Exception as e:
                logger.debug("OpenRedirect: error testing payload %s: %s", payload, e)
                continue
        return None
