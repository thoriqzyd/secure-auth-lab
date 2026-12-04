"""secure_auth: a small, dependency-free authentication module (educational)."""
from .service import AuthService, LoginResult, PolicyError

__all__ = ["AuthService", "LoginResult", "PolicyError"]
