"""Local role grants. Resource ownership remains a separate database check."""

from typing import Literal

from .contract import Unavailable

Role = Literal["ADMIN", "SECURITY_ANALYST", "VIEWER"]
Permission = Literal["read", "write", "export", "operate"]

GRANTS: dict[Role, frozenset[Permission]] = {
    "ADMIN": frozenset({"read", "write", "export", "operate"}),
    "SECURITY_ANALYST": frozenset({"read", "write", "export"}),
    "VIEWER": frozenset({"read"}),
}


def require(role: Role, permission: Permission) -> None:
    if permission not in GRANTS.get(role, frozenset()):
        raise Unavailable("permission_denied", 403)
