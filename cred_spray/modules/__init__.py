"""Service-module discovery with explicit dependency diagnostics."""

import importlib
import inspect
import pkgutil
from pathlib import Path

from .base import ServiceModule


class ModuleRegistry:
    """Discover service implementations without hiding broken imports."""

    _modules: dict[str, type[ServiceModule]] = {}
    _discovered = False
    _skipped: list[str] = []
    _skipped_packages: list[str] = []
    _errors: dict[str, str] = {}

    _PIP_MAP = {
        "cassandra_mod": "cassandra-driver",
        "memcached": "pymemcache",
        "mongodb": "pymongo",
        "oracle": "oracledb",
        "snmp": "pysnmp",
        "winrm_mod": "pywinrm",
        "kerberos_mod": "impacket",
        "ldap_mod": "ldap3",
        "redis_mod": "redis",
        "mqtt": "paho-mqtt",
        "mysql": "pymysql",
        "postgres": "psycopg2-binary",
        "mssql": "impacket",
        "smb": "impacket",
        "elasticsearch": "requests",
        "couchdb": "requests",
        "http_basic": "requests",
        "ssh": "paramiko",
        "vnc": "pycryptodome",
    }

    @classmethod
    def reset(cls) -> None:
        """Clear cached discovery state, primarily for embedders and tests."""
        cls._modules = {}
        cls._discovered = False
        cls._skipped = []
        cls._skipped_packages = []
        cls._errors = {}

    @classmethod
    def discover(cls) -> None:
        if cls._discovered:
            return
        cls.reset()
        package_path = str(Path(__file__).parent)
        for _finder, modname, ispkg in pkgutil.iter_modules([package_path]):
            if ispkg or modname in {"__init__", "base"}:
                continue
            qualified_name = f"{__name__}.{modname}"
            try:
                imported = importlib.import_module(qualified_name)
            except ModuleNotFoundError as exc:
                # Only optional third-party imports are skippable. A missing
                # internal module is a packaging bug and must remain visible.
                if exc.name and exc.name.startswith("cred_spray"):
                    raise
                cls._skipped.append(modname)
                cls._errors[modname] = str(exc)
                package = cls._PIP_MAP.get(modname)
                if package and package not in cls._skipped_packages:
                    cls._skipped_packages.append(package)
                continue
            except Exception as exc:
                # cassandra-driver can install successfully yet have no usable
                # event loop (notably asyncore removal in Python 3.12+).
                if modname != "cassandra_mod" or exc.__class__.__name__ != "DependencyException":
                    raise
                cls._skipped.append(modname)
                cls._errors[modname] = str(exc)
                # Reinstalling the same driver will not fix its event-loop
                # backend, so do not print a misleading pip-install remedy.
                continue

            for _, candidate in inspect.getmembers(imported, inspect.isclass):
                if (
                    candidate is ServiceModule
                    or not issubclass(candidate, ServiceModule)
                    or candidate.__module__ != qualified_name
                    or not candidate.name
                ):
                    continue
                existing = cls._modules.get(candidate.name)
                if existing is not None and existing is not candidate:
                    raise RuntimeError(
                        f"duplicate service name {candidate.name!r}: "
                        f"{existing.__module__} and {candidate.__module__}"
                    )
                cls._modules[candidate.name] = candidate
        cls._discovered = True

    @classmethod
    def skipped_modules(cls) -> list[str]:
        cls.discover()
        return list(cls._skipped)

    @classmethod
    def skipped_errors(cls) -> dict[str, str]:
        cls.discover()
        return dict(cls._errors)

    @classmethod
    def print_skipped(cls, console) -> None:
        cls.discover()
        if cls._skipped:
            console.print(f"  [dim]Unavailable modules: {', '.join(cls._skipped)}[/dim]")
            if cls._skipped_packages:
                console.print(
                    f"  [dim]Install missing dependencies with: python -m pip install {' '.join(cls._skipped_packages)}[/dim]"
                )
            for name in cls._skipped:
                if name not in cls._PIP_MAP or cls._PIP_MAP[name] not in cls._skipped_packages:
                    detail = cls._errors.get(name, "unknown import error").splitlines()[0]
                    console.print(f"  [dim]{name}: {detail}[/dim]")

    @classmethod
    def get_module(cls, name: str) -> type[ServiceModule] | None:
        cls.discover()
        return cls._modules.get(name)

    @classmethod
    def get_all(cls) -> dict[str, type[ServiceModule]]:
        cls.discover()
        return dict(cls._modules)

    @classmethod
    def get_for_port(cls, port: int) -> list[type[ServiceModule]]:
        cls.discover()
        return [
            module
            for module in cls._modules.values()
            if module.default_port == port or port in module.alternate_ports
        ]
