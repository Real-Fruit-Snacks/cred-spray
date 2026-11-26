"""Build the single endpoint plan used by dry-run and live execution."""

from collections.abc import Iterable
from dataclasses import dataclass, replace

from cred_spray.core.models import Target
from cred_spray.modules.base import ServiceModule


@dataclass(frozen=True, slots=True)
class PlannedEndpoint:
    module: type[ServiceModule]
    target: Target

    @property
    def service(self) -> str:
        return self.module.name


def deduplicate_targets(targets: Iterable[Target]) -> list[Target]:
    """Remove exact duplicates without collapsing distinct service ports."""
    result: list[Target] = []
    seen: set[tuple[str, int | None, str | None]] = set()
    for target in targets:
        key = (target.host, target.port, target.service)
        if key not in seen:
            seen.add(key)
            result.append(target)
    return result


def build_endpoints(
    targets: Iterable[Target],
    modules: dict[str, type[ServiceModule]],
    port_overrides: dict[str, int] | None = None,
) -> list[PlannedEndpoint]:
    overrides = port_overrides or {}
    endpoints: list[PlannedEndpoint] = []
    seen: set[tuple[str, int, str]] = set()
    for target in deduplicate_targets(targets):
        if target.service:
            module = modules.get(target.service)
            candidates = [module] if module else []
        else:
            candidates = list(modules.values())
        for module in candidates:
            if module is None:
                continue
            if (
                not target.service
                and target.port is not None
                and target.port != module.default_port
                and target.port not in module.alternate_ports
            ):
                continue
            port = target.port or overrides.get(module.name, module.default_port)
            key = (target.host, port, module.name)
            if key in seen:
                continue
            seen.add(key)
            endpoints.append(
                PlannedEndpoint(
                    module=module,
                    target=replace(target, port=port, service=module.name),
                )
            )
    return endpoints
