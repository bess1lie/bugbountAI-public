"""CLI package facade.

Imports are deferred until an attribute is actually requested.  Importing
``framework.cli.main`` here would put the submodule into ``sys.modules`` before
``python3 -m framework.cli.main`` runs it, which makes runpy emit a
``RuntimeWarning`` about unpredictable module state.  The public names
(``create_parser`` and ``main``) remain available via ``from framework.cli
import ...``.
"""

from __future__ import annotations

from typing import Any

__all__ = ["create_parser", "main"]


def __getattr__(name: str) -> Any:
    if name in __all__:
        from importlib import import_module

        module = import_module("framework.cli.main")
        # Importing the submodule sets ``framework.cli.main`` to the module
        # object.  Restore all historical package-level re-exports (callables)
        # before returning, so ``from framework.cli import ...`` is stable
        # regardless of import order.
        for exported in __all__:
            globals()[exported] = getattr(module, exported)
        return globals()[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
