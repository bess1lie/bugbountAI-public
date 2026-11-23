from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest

from framework.prompts import (
    PromptCache,
    PromptCategory,
    PromptNotFoundError,
    PromptRegistry,
    PromptRegistryError,
    PromptStatus,
    PromptTemplate,
    PromptValidator,
    PromptVariable,
    render_prompt,
)


@pytest.fixture
def sample_template() -> PromptTemplate:
    return PromptTemplate(
        name="test.hello",
        version="1.0.0",
        template="Hello, {{name}}! You are {{age}} years old.",
        system_prompt="You are a greeting bot.",
        category=PromptCategory.GENERAL,
        variables=[
            PromptVariable(name="name", type="str", required=True),
            PromptVariable(name="age", type="int", required=True),
        ],
        description="Test greeting prompt",
    )


@pytest.fixture(autouse=True)
def reset_singletons():
    PromptRegistry.reset_instance()
    PromptCache.reset_instance()
    yield
    PromptRegistry.reset_instance()
    PromptCache.reset_instance()


class TestPromptTemplate:
    def test_create_template(self, sample_template: PromptTemplate) -> None:
        assert sample_template.name == "test.hello"
        assert sample_template.version == "1.0.0"
        assert sample_template.prompt_id == "test.hello:1.0.0"
        assert len(sample_template.variables) == 2

    def test_render_template(self, sample_template: PromptTemplate) -> None:
        rendered_prompt, rendered_system = sample_template.render(name="Alice", age=30)
        assert "Alice" in rendered_prompt
        assert "30" in rendered_prompt
        assert rendered_system == "You are a greeting bot."

    def test_render_missing_required_variable(self, sample_template: PromptTemplate) -> None:
        with pytest.raises(ValueError, match="Required variable"):
            sample_template.render(name="Alice")

    def test_render_with_default_variable(self) -> None:
        template = PromptTemplate(
            name="test.default",
            version="1.0.0",
            template="Hello, {{name}}!",
            variables=[
                PromptVariable(name="name", type="str", required=True, default="World"),
            ],
        )
        rendered_prompt, _ = template.render()
        assert "World" in rendered_prompt

    def test_content_hash(self, sample_template: PromptTemplate) -> None:
        hash1 = sample_template.content_hash
        hash2 = sample_template.content_hash
        assert hash1 == hash2
        assert len(hash1) == 16

    def test_to_dict_from_dict(self, sample_template: PromptTemplate) -> None:
        data = sample_template.to_dict()
        restored = PromptTemplate.from_dict(data)
        assert restored.name == sample_template.name
        assert restored.version == sample_template.version
        assert restored.template == sample_template.template
        assert len(restored.variables) == len(sample_template.variables)


class TestPromptValidator:
    def test_valid_template(self, sample_template: PromptTemplate) -> None:
        validator = PromptValidator()
        errors = validator.validate_template(sample_template)
        assert errors == []

    def test_missing_name(self) -> None:
        template = PromptTemplate(name="", version="1.0.0", template="Hello")
        validator = PromptValidator()
        errors = validator.validate_template(template)
        assert any("name" in e.lower() for e in errors)

    def test_invalid_version_format(self) -> None:
        template = PromptTemplate(name="test", version="1.0", template="Hello")
        validator = PromptValidator()
        errors = validator.validate_template(template)
        assert any("version" in e.lower() for e in errors)

    def test_duplicate_variable_names(self) -> None:
        template = PromptTemplate(
            name="test",
            version="1.0.0",
            template="{{x}} {{x}}",
            variables=[
                PromptVariable(name="x", type="str"),
                PromptVariable(name="x", type="str"),
            ],
        )
        validator = PromptValidator()
        errors = validator.validate_template(template)
        assert any("duplicate" in e.lower() for e in errors)

    def test_undefined_placeholder(self) -> None:
        template = PromptTemplate(
            name="test",
            version="1.0.0",
            template="{{undefined_var}}",
            variables=[],
        )
        validator = PromptValidator()
        errors = validator.validate_template(template)
        assert any("undefined" in e.lower() or "not defined" in e.lower() for e in errors)

    def test_validate_render_input(self, sample_template: PromptTemplate) -> None:
        validator = PromptValidator()
        errors = validator.validate_render_input(sample_template, {"name": "Alice", "age": 30})
        assert errors == []

    def test_validate_render_missing_required(self, sample_template: PromptTemplate) -> None:
        validator = PromptValidator()
        errors = validator.validate_render_input(sample_template, {"name": "Alice"})
        assert any("required" in e.lower() for e in errors)

    def test_validate_render_wrong_type(self, sample_template: PromptTemplate) -> None:
        validator = PromptValidator()
        errors = validator.validate_render_input(sample_template, {"name": "Alice", "age": "thirty"})
        assert any("expected int" in e.lower() for e in errors)


class TestPromptCache:
    def test_cache_put_get(self) -> None:
        from framework.prompts.models import PromptRenderResult
        cache = PromptCache.get_instance()
        cache.clear()
        result = PromptRenderResult(
            prompt_id="test:1.0.0",
            rendered_prompt="Hello",
            rendered_system="System",
            variables_used={"name": "Alice"},
            content_hash="abc123",
        )
        cache.put("test:1.0.0", {"name": "Alice"}, result)
        cached = cache.get("test:1.0.0", {"name": "Alice"})
        assert cached is not None
        assert cached.rendered_prompt == "Hello"
        assert cached.cached is True

    def test_cache_miss(self) -> None:
        cache = PromptCache.get_instance()
        cache.clear()
        result = cache.get("nonexistent:1.0.0", {})
        assert result is None

    def test_cache_invalidate(self) -> None:
        from framework.prompts.models import PromptRenderResult
        cache = PromptCache.get_instance()
        cache.clear()
        result = PromptRenderResult(
            prompt_id="test:1.0.0",
            rendered_prompt="Hello",
            rendered_system="System",
            variables_used={},
            content_hash="abc123",
        )
        cache.put("test:1.0.0", {}, result)
        count = cache.invalidate("test:1.0.0")
        assert count > 0
        assert cache.get("test:1.0.0", {}) is None

    def test_cache_stats(self) -> None:
        cache = PromptCache.get_instance()
        cache.clear()
        stats = cache.stats()
        assert "size" in stats
        assert "hits" in stats
        assert "misses" in stats


class TestPromptRegistry:
    def test_register_and_get(self, sample_template: PromptTemplate) -> None:
        registry = PromptRegistry.get_instance()
        registry.register(sample_template)
        retrieved = registry.get("test.hello:1.0.0")
        assert retrieved.name == "test.hello"
        assert retrieved.version == "1.0.0"

    def test_register_duplicate_raises(self, sample_template: PromptTemplate) -> None:
        registry = PromptRegistry.get_instance()
        registry.register(sample_template)
        with pytest.raises(PromptRegistryError):
            registry.register(sample_template)

    def test_register_overwrite(self, sample_template: PromptTemplate) -> None:
        registry = PromptRegistry.get_instance()
        registry.register(sample_template)
        sample_template.description = "Updated"
        registry.register(sample_template, overwrite=True)
        retrieved = registry.get("test.hello:1.0.0")
        assert retrieved.description == "Updated"

    def test_get_not_found(self) -> None:
        registry = PromptRegistry.get_instance()
        with pytest.raises(PromptNotFoundError):
            registry.get("nonexistent:1.0.0")

    def test_get_active(self, sample_template: PromptTemplate) -> None:
        registry = PromptRegistry.get_instance()
        registry.register(sample_template)
        retrieved = registry.get_active("test.hello")
        assert retrieved.version == "1.0.0"

    def test_list_prompts(self, sample_template: PromptTemplate) -> None:
        registry = PromptRegistry.get_instance()
        registry.register(sample_template)
        prompts = registry.list_prompts()
        assert len(prompts) == 1
        assert prompts[0]["name"] == "test.hello"

    def test_list_prompts_by_category(self, sample_template: PromptTemplate) -> None:
        registry = PromptRegistry.get_instance()
        registry.register(sample_template)
        prompts = registry.list_prompts(category=PromptCategory.GENERAL)
        assert len(prompts) == 1
        prompts = registry.list_prompts(category=PromptCategory.ANALYSIS)
        assert len(prompts) == 0

    def test_render(self, sample_template: PromptTemplate) -> None:
        registry = PromptRegistry.get_instance()
        registry.register(sample_template)
        result = registry.render("test.hello:1.0.0", {"name": "Bob", "age": 25})
        assert "Bob" in result.rendered_prompt
        assert "25" in result.rendered_prompt
        assert result.cached is False

    def test_render_with_cache(self, sample_template: PromptTemplate) -> None:
        PromptCache.reset_instance()
        PromptRegistry.reset_instance()
        registry = PromptRegistry.get_instance()
        registry.register(sample_template)
        result1 = registry.render("test.hello:1.0.0", {"name": "Bob", "age": 25})
        result2 = registry.render("test.hello:1.0.0", {"name": "Bob", "age": 25})
        assert result1.cached is False
        assert result2.cached is True

    def test_deregister(self, sample_template: PromptTemplate) -> None:
        registry = PromptRegistry.get_instance()
        registry.register(sample_template)
        registry.deregister("test.hello:1.0.0")
        with pytest.raises(PromptNotFoundError):
            registry.get("test.hello:1.0.0")

    def test_deprecate(self, sample_template: PromptTemplate) -> None:
        registry = PromptRegistry.get_instance()
        registry.register(sample_template)
        registry.deprecate("test.hello:1.0.0")
        retrieved = registry.get("test.hello:1.0.0")
        assert retrieved.status == PromptStatus.DEPRECATED

    def test_load_from_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            template_data = {
                "name": "loaded.test",
                "version": "1.0.0",
                "template": "Loaded: {{x}}",
                "variables": [{"name": "x", "type": "str"}],
            }
            fpath = Path(tmpdir) / "loaded.test.json"
            fpath.write_text(json.dumps(template_data))

            registry = PromptRegistry.get_instance()
            count = registry.load_from_directory(tmpdir)
            assert count == 1
            retrieved = registry.get("loaded.test:1.0.0")
            assert retrieved.name == "loaded.test"

    def test_export_prompt(self, sample_template: PromptTemplate) -> None:
        registry = PromptRegistry.get_instance()
        registry.register(sample_template)
        exported = registry.export_prompt("test.hello:1.0.0")
        data = json.loads(exported)
        assert data["name"] == "test.hello"

    def test_health(self, sample_template: PromptTemplate) -> None:
        registry = PromptRegistry.get_instance()
        registry.register(sample_template)
        health = registry.health()
        assert health["healthy"] is True
        assert health["total_prompts"] == 1


class TestRenderPromptFunction:
    def test_render_prompt_convenience(self, sample_template: PromptTemplate) -> None:
        registry = PromptRegistry.get_instance()
        registry.register(sample_template)
        result = render_prompt("test.hello:1.0.0", {"name": "Charlie", "age": 35})
        assert "Charlie" in result.rendered_prompt
        assert "35" in result.rendered_prompt
