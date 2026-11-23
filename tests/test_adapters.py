from __future__ import annotations

from framework.adapters import SubfinderAdapter, DnsxAdapter, HttpxAdapter, KatanaAdapter, FfufAdapter


def test_subfinder_build_cmd():
    a = SubfinderAdapter()
    cmd = a.build_cmd("example.com")
    assert "subfinder" in cmd
    assert "-d" in cmd
    assert "example.com" in cmd
    assert "-json" in cmd
    assert "-silent" in cmd


def test_subfinder_validate():
    a = SubfinderAdapter()
    assert a.validate_target("example.com") is True
    assert a.validate_target("http://example.com") is False
    assert a.validate_target("localhost") is False  # no dot


def test_subfinder_recursive():
    a = SubfinderAdapter()
    cmd = a.build_cmd("example.com", recursive=True)
    assert "-recursive" in cmd


def test_dnsx_build_cmd():
    a = DnsxAdapter()
    cmd = a.build_cmd("example.com")
    assert "dnsx" in cmd
    assert "-a" in cmd  # default

    cmd = a.build_cmd("example.com", a=True, cname=True)
    assert "-a" in cmd
    assert "-cname" in cmd

    cmd = a.build_cmd("example.com", aaaa=True)
    assert "-aaaa" in cmd


def test_httpx_build_cmd():
    a = HttpxAdapter()
    cmd = a.build_cmd("https://example.com")
    assert "httpx" in cmd
    assert "-status-code" in cmd
    assert "-tech-detect" in cmd
    assert "-timeout" in cmd
    assert "10" in cmd


def test_httpx_validate():
    a = HttpxAdapter()
    assert a.validate_target("https://example.com") is True
    assert a.validate_target("http://example.com/path") is True
    assert a.validate_target("example.com") is False  # no scheme


def test_httpx_follow_redirects():
    a = HttpxAdapter()
    cmd = a.build_cmd("https://example.com", follow_redirects=True)
    assert "-follow-redirects" in cmd


def test_katana_build_cmd():
    a = KatanaAdapter()
    cmd = a.build_cmd("https://example.com")
    assert "katana" in cmd
    # JSON Lines output — parse_output reads one JSON object per line.
    assert "-jsonl" in cmd

    cmd = a.build_cmd("https://example.com", depth=3)
    assert "-d" in cmd
    assert "3" in cmd


def test_katana_validate():
    a = KatanaAdapter()
    assert a.validate_target("https://example.com") is True
    assert a.validate_target("http://example.com/path") is True
    assert a.validate_target("example.com") is False


def test_ffuf_build_cmd():
    a = FfufAdapter()
    cmd = a.build_cmd("https://example.com")
    assert "ffuf" in cmd
    assert "FUZZ" in str(cmd)

    cmd = a.build_cmd("https://example.com", wordlist="/tmp/custom.txt")
    wl_idx = cmd.index("-w")
    assert cmd[wl_idx + 1] == "/tmp/custom.txt"


def test_ffuf_recursive():
    a = FfufAdapter()
    cmd = a.build_cmd("https://example.com", recursive=True)
    assert "-recursion" in cmd


def test_ffuf_validate():
    a = FfufAdapter()
    assert a.validate_target("https://example.com") is True
    assert a.validate_target("example.com") is False


def test_all_adapters_no_run_without_tool():
    """Ensure adapters report failure gracefully when tool is missing (ffuf)."""
    from framework.core.adapter_base import AdapterResult

    a = FfufAdapter()
    result = a.run("https://example.com", timeout=5)
    assert isinstance(result, AdapterResult)
