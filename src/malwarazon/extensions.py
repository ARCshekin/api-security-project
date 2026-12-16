from importlib import import_module

from fastapi import FastAPI

from malwarazon.config import get_settings


def load_extensions(app: FastAPI) -> None:
    for module_name in get_settings().extension_modules:
        register = getattr(import_module(module_name), "register", None)
        if not callable(register):
            raise RuntimeError(f"Extension {module_name!r} must define register(app)")
        register(app)
