"""Symmetric JWT token service using HMAC."""

from __future__ import annotations

from typing import Any

from jose import jwt

from fractal_tokens.services.generic import TokenPayloadT
from fractal_tokens.services.jwt import JwtTokenService
from fractal_tokens.settings import ACCESS_TOKEN_EXPIRATION_SECONDS


class SymmetricJwtTokenService(JwtTokenService[TokenPayloadT]):
    """JWT token service using symmetric (HMAC) encryption.

    Uses HS256 algorithm by default. The same secret key is used
    for both signing and verification.

    Attributes:
        issuer: The token issuer claim.
        secret_key: The secret key for HMAC signing.
        algorithm: The HMAC algorithm (default: HS256).
        audience: The token audience claim.
        options: Additional options for JWT decoding.
    """

    def __init__(
        self,
        issuer: str,
        secret_key: str,
        audience: str = "",
        options: dict[str, Any] | None = None,
        *args: Any,
        **kwargs: Any,
    ) -> None:
        """Initialize the symmetric JWT token service.

        Args:
            issuer: The token issuer claim.
            secret_key: The secret key for HMAC signing.
            audience: The token audience claim (default: empty string).
            options: Additional options for JWT decoding.
            *args: Additional arguments passed to parent.
            **kwargs: Additional keyword arguments passed to parent.
        """
        super().__init__(*args, **kwargs)
        self.issuer = issuer
        self.secret_key = secret_key
        self.algorithm = "HS256"
        self.audience = audience
        self.options = options

    def generate(
        self,
        payload: dict[str, Any],
        token_type: str = "access",
        seconds_valid: int = ACCESS_TOKEN_EXPIRATION_SECONDS,
    ) -> str:
        """Generate a JWT token.

        Args:
            payload: Dictionary of claims to include in the token.
            token_type: Type of token (e.g., "access", "refresh").
            seconds_valid: Number of seconds the token should be valid.

        Returns:
            The generated JWT string.
        """
        prepared_payload = self._prepare(
            payload, token_type, seconds_valid, self.issuer, self.audience
        )
        return jwt.encode(
            prepared_payload,
            self.secret_key,
            algorithm=self.algorithm,
        )

    def decode(self, token: str) -> dict[str, Any]:
        """Decode a JWT token with verification.

        Args:
            token: The JWT string to decode.

        Returns:
            The decoded payload as a dictionary.

        Raises:
            ExpiredSignatureError: If the token has expired.
            JWTError: If the token is invalid.
        """
        return jwt.decode(
            token,
            self.secret_key,
            algorithms=[self.algorithm],
            options=self.options,
        )

    def get_unverified_claims(self, token: str) -> dict[str, Any]:
        """Get claims from a token without verification.

        Args:
            token: The JWT string.

        Returns:
            The token claims as a dictionary.
        """
        return jwt.get_unverified_claims(token)


__all__ = [
    "SymmetricJwtTokenService",
]
