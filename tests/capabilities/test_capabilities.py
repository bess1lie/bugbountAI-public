from __future__ import annotations

import pytest

from framework.capabilities import (
    Capability,
    CapabilityCategory,
    CapabilityManifest,
    CapabilityRegistry,
    CapabilityStatus,
    register_all_capabilities,
)


@pytest.fixture
def registry():
    CapabilityRegistry.reset_instance()
    registry = CapabilityRegistry.get_instance()
    yield registry
    CapabilityRegistry.reset_instance()


@pytest.fixture
def sample_manifest():
    return CapabilityManifest(
        capability_id="test_cap",
        name="Test Capability",
        description="A test capability",
        category=CapabilityCategory.DISCOVERY,
    )


class TestCapabilityManifest:
    def test_create_manifest(self, sample_manifest: CapabilityManifest) -> None:
        assert sample_manifest.capability_id == "test_cap"
        assert sample_manifest.name == "Test Capability"
        assert sample_manifest.category == CapabilityCategory.DISCOVERY

    def test_to_dict_from_dict(self, sample_manifest: CapabilityManifest) -> None:
        data = sample_manifest.to_dict()
        restored = CapabilityManifest.from_dict(data)
        assert restored.capability_id == sample_manifest.capability_id
        assert restored.name == sample_manifest.name


class TestCapability:
    def test_execute_success(self, sample_manifest: CapabilityManifest) -> None:
        def handler(input_data: dict) -> dict:
            return {"result": "success"}

        capability = Capability(sample_manifest, handler)
        result = capability.execute({})
        assert result.success is True
        assert result.output["result"] == "success"

    def test_execute_failure(self, sample_manifest: CapabilityManifest) -> None:
        def handler(input_data: dict) -> dict:
            raise ValueError("Test error")

        capability = Capability(sample_manifest, handler)
        result = capability.execute({})
        assert result.success is False
        assert "Test error" in result.error

    def test_disable_enable(self, sample_manifest: CapabilityManifest) -> None:
        capability = Capability(sample_manifest, lambda x: x)
        assert capability.status == CapabilityStatus.AVAILABLE

        capability.disable()
        assert capability.status == CapabilityStatus.DISABLED

        result = capability.execute({})
        assert result.success is False

        capability.enable()
        assert capability.status == CapabilityStatus.AVAILABLE


class TestCapabilityRegistry:
    def test_register_capability(self, registry: CapabilityRegistry, sample_manifest: CapabilityManifest) -> None:
        registry.register(sample_manifest, lambda x: x)
        cap = registry.get("test_cap")
        assert cap is not None
        assert cap.manifest.capability_id == "test_cap"

    def test_unregister_capability(self, registry: CapabilityRegistry, sample_manifest: CapabilityManifest) -> None:
        registry.register(sample_manifest, lambda x: x)
        registry.unregister("test_cap")
        cap = registry.get("test_cap")
        assert cap is None

    def test_execute_capability(self, registry: CapabilityRegistry, sample_manifest: CapabilityManifest) -> None:
        def handler(input_data: dict) -> dict:
            return {"executed": True}

        registry.register(sample_manifest, handler)
        result = registry.execute("test_cap", {})
        assert result.success is True
        assert result.output["executed"] is True

    def test_execute_nonexistent(self, registry: CapabilityRegistry) -> None:
        result = registry.execute("nonexistent", {})
        assert result.success is False
        assert "not found" in result.error

    def test_list_capabilities(self, registry: CapabilityRegistry) -> None:
        manifest1 = CapabilityManifest(
            capability_id="cap1", name="Cap 1", description="Desc", category=CapabilityCategory.DISCOVERY
        )
        manifest2 = CapabilityManifest(
            capability_id="cap2", name="Cap 2", description="Desc", category=CapabilityCategory.VALIDATION
        )
        registry.register(manifest1, lambda x: x)
        registry.register(manifest2, lambda x: x)

        all_caps = registry.list_capabilities()
        assert len(all_caps) == 2

        discovery_caps = registry.list_capabilities(category=CapabilityCategory.DISCOVERY)
        assert len(discovery_caps) == 1

    def test_get_statistics(self, registry: CapabilityRegistry, sample_manifest: CapabilityManifest) -> None:
        registry.register(sample_manifest, lambda x: x)
        stats = registry.get_statistics()
        assert stats["total_capabilities"] == 1
        assert stats["available"] == 1


class TestRegisterAllCapabilities:
    def test_register_all(self, registry: CapabilityRegistry) -> None:
        register_all_capabilities()
        stats = registry.get_statistics()
        assert stats["total_capabilities"] == 18

    def test_discover_api(self, registry: CapabilityRegistry) -> None:
        register_all_capabilities()
        result = registry.execute("discover_api", {"target": "https://example.com"})
        assert result.success is True
        assert "endpoints" in result.output

    def test_discover_parameters(self, registry: CapabilityRegistry) -> None:
        register_all_capabilities()
        result = registry.execute("discover_parameters", {"url": "https://example.com?page=1&size=10"})
        assert result.success is True
        assert "parameters" in result.output

    def test_normalize_http(self, registry: CapabilityRegistry) -> None:
        register_all_capabilities()
        result = registry.execute("normalize_http", {"headers": {"Content-Type": "application/json"}})
        assert result.success is True
        assert "normalized" in result.output

    def test_validate_cors(self, registry: CapabilityRegistry) -> None:
        register_all_capabilities()
        result = registry.execute("validate_cors", {"headers": {"access-control-allow-origin": "*"}})
        assert result.success is True
        assert "valid" in result.output
        assert result.output["valid"] is False

    def test_export_reproducible_request(self, registry: CapabilityRegistry) -> None:
        register_all_capabilities()
        result = registry.execute(
            "export_reproducible_request",
            {"method": "GET", "url": "https://example.com", "headers": {"Authorization": "Bearer token"}},
        )
        assert result.success is True
        assert "curl" in result.output
        assert "curl" in result.output["curl"]
