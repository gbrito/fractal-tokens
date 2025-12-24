"""JWT token services."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from jose import ExpiredSignatureError, JWTError

from fractal_tokens.exceptions import TokenExpiredException, TokenInvalidException
from fractal_tokens.services.generic import TokenPayload, TokenPayloadT, TokenService


class JwtTokenService(TokenService[TokenPayloadT], ABC):
    """Abstract base class for JWT-based token services.

    This class provides JWT-specific verification logic using python-jose.
    Subclasses should implement the decode method for their specific
    encryption scheme (symmetric or asymmetric).
    """

    @abstractmethod
    def decode(self, token: str) -> dict[str, Any]:
        """Decode a JWT token.

        Args:
            token: The JWT string to decode.

        Returns:
            The decoded payload as a dictionary.
        """
        raise NotImplementedError

    def verify(self, token: str, *, typ: str = "access") -> TokenPayloadT:
        """Verify a JWT token and return its payload.

        Args:
            token: The JWT string to verify.
            typ: Expected token type (e.g., "access", "refresh").

        Returns:
            The verified token payload.

        Raises:
            TokenExpiredException: If the token has expired.
            TokenInvalidException: If the token is invalid or has wrong type.
        """
        try:
            payload = self.decode(token)
        except ExpiredSignatureError:
            raise TokenExpiredException() from None
        except JWTError:
            raise TokenInvalidException() from None

        if payload.get("typ") != typ:
            raise TokenInvalidException()

        return self.token_payload_cls(**payload)  # type: ignore[return-value]


__all__ = [
    "JwtTokenService",
]
