"""Offline role preferences and immutable fixture route bindings."""
from dataclasses import dataclass
from types import MappingProxyType

ROLES = ("solver", "proposer", "selector", "diagnostic_test_author")
# Preferences identify a model family, not a qualified deployment or entitlement.
HAIKU_PREFERENCES = MappingProxyType({role: "haiku" for role in ROLES})
FAKE_ROUTES = frozenset({"fake", "fake-alternate"})


@dataclass(frozen=True)
class RouteBinding:
    task: str
    epoch: str
    release: str
    role: str
    route: str
    preference: str


def resolve_binding(task, epoch, release, role, overrides=None):
    """Resolve only declared offline fakes; no provider dispatch is performed."""
    if any(type(value) is not str or not value for value in (task, epoch, release)):
        raise ValueError("task, epoch and release are required")
    if role not in ROLES:
        raise ValueError("unknown role")
    if overrides is None:
        overrides = {}
    if type(overrides) is not dict or any(key not in ROLES for key in overrides):
        raise ValueError("invalid role overrides")
    if any(type(route) is not str or route not in FAKE_ROUTES for route in overrides.values()):
        raise ValueError("unknown or unqualified route")
    return RouteBinding(task, epoch, release, role, overrides.get(role, "fake"),
                        HAIKU_PREFERENCES[role])
