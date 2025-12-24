"""Asymmetric JWT token service using RSA."""

from __future__ import annotations

from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.types import PublicKeyTypes
from jose import jwt

from fractal_tokens.exceptions import (
    NoPrivateKeyException,
    NoPublicKeyException,
    NotAllowedException,
)
from fractal_tokens.services.generic import TokenPayloadT
from fractal_tokens.services.jwk import JwkService
from fractal_tokens.services.jwt import JwtTokenService
from fractal_tokens.settings import ACCESS_TOKEN_EXPIRATION_SECONDS


class AsymmetricJwtTokenService(JwtTokenService[TokenPayloadT]):
    """JWT token service using asymmetric (RSA) encryption.

    Uses RS256 algorithm by default. Requires a private key for signing
    and a public key for verification.

    Attributes:
        issuer: The token issuer claim.
        private_key: The private key for signing.
        public_key: The public key for verification.
        audience: The token audience claim.
        options: Additional options for JWT decoding.
        algorithm: The RSA algorithm (default: RS256).
    """

    def __init__(
        self,
        issuer: str,
        private_key: str,
        public_key: PublicKeyTypes | str | None = None,
        audience: str = "",
        options: dict[str, Any] | None = None,
        *args: Any,
        **kwargs: Any,
    ) -> None:
        """Initialize the asymmetric JWT token service.

        Args:
            issuer: The token issuer claim.
            private_key: The private key for signing (PEM format).
            public_key: The public key for verification. Can be a string (PEM)
                or a cryptography public key object.
            audience: The token audience claim (default: empty string).
            options: Additional options for JWT decoding.
            *args: Additional arguments passed to parent.
            **kwargs: Additional keyword arguments passed to parent.
        """
        super().__init__(*args, **kwargs)
        self.issuer = issuer
        self.audience = audience
        self.private_key = private_key

        if isinstance(public_key, str):
            self.public_key = public_key
        elif public_key is not None:
            self.public_key = public_key.public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            ).decode("utf-8")
        else:
            self.public_key = ""

        self.options = options if options else {}
        self.algorithm = "RS256"

    def generate(
        self,
        payload: dict[str, Any],
        token_type: str = "access",
        seconds_valid: int = ACCESS_TOKEN_EXPIRATION_SECONDS,
    ) -> str:
        """Generate a JWT token using RSA signing.

        Args:
            payload: Dictionary of claims to include in the token.
            token_type: Type of token (e.g., "access", "refresh").
            seconds_valid: Number of seconds the token should be valid.

        Returns:
            The generated JWT string.

        Raises:
            NoPrivateKeyException: If no private key is configured.
        """
        if not self.private_key:
            raise NoPrivateKeyException(
                "Cannot generate asymmetric token since no private key provided!"
            )
        prepared_payload = self._prepare(
            payload, token_type, seconds_valid, self.issuer, self.audience
        )
        return jwt.encode(
            prepared_payload,
            self.private_key,
            algorithm=self.algorithm,
        )

    def decode(self, token: str) -> dict[str, Any]:
        """Decode a JWT token with RSA verification.

        Args:
            token: The JWT string to decode.

        Returns:
            The decoded payload as a dictionary.

        Raises:
            NoPublicKeyException: If no public key is configured.
            ExpiredSignatureError: If the token has expired.
            JWTError: If the token is invalid.
        """
        if not self.public_key:
            raise NoPublicKeyException(
                "Cannot decode asymmetric token since no public key provided!"
            )
        return jwt.decode(
            token,
            self.public_key,
            algorithms=[self.algorithm],
            issuer=self.issuer,
            audience=self.audience,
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


class ExtendedAsymmetricJwtTokenService(AsymmetricJwtTokenService[TokenPayloadT]):
    """Extended asymmetric JWT service with JWK support.

    This service can use JWK (JSON Web Key) sets for key management,
    allowing for key rotation and multiple keys identified by key ID (kid).

    Attributes:
        kid: Key ID for the private key.
        jwk_service: Service for fetching JWK sets.
    """

    def __init__(
        self,
        issuer: str,
        private_key: str,
        kid: str,
        jwk_service: JwkService | None = None,
        audience: str = "",
        options: dict[str, Any] | None = None,
        *args: Any,
        **kwargs: Any,
    ) -> None:
        """Initialize the extended asymmetric JWT token service.

        Args:
            issuer: The token issuer claim.
            private_key: The private key for signing (PEM format).
            kid: Key ID for the private key, included in token headers.
            jwk_service: Service for fetching public keys from JWK sets.
            audience: The token audience claim (default: empty string).
            options: Additional options for JWT decoding.
            *args: Additional arguments passed to parent.
            **kwargs: Additional keyword arguments passed to parent.
        """
        super().__init__(
            issuer=issuer,
            private_key=private_key,
            audience=audience,
            options=options,
            *args,
            **kwargs,
        )
        self.kid = kid
        self.jwk_service = jwk_service

    def generate(
        self,
        payload: dict[str, Any],
        token_type: str = "access",
        seconds_valid: int = ACCESS_TOKEN_EXPIRATION_SECONDS,
    ) -> str:
        """Generate a JWT token with key ID in headers.

        Args:
            payload: Dictionary of claims to include in the token.
            token_type: Type of token (e.g., "access", "refresh").
            seconds_valid: Number of seconds the token should be valid.

        Returns:
            The generated JWT string with kid header.

        Raises:
            NoPrivateKeyException: If no private key is configured.
        """
        if not self.private_key:
            raise NoPrivateKeyException(
                "Cannot generate asymmetric token since no private key supplied!"
            )
        prepared_payload = self._prepare(
            payload, token_type, seconds_valid, self.issuer, self.audience
        )
        return jwt.encode(
            prepared_payload,
            self.private_key,
            algorithm=self.algorithm,
            headers={"kid": self.kid},
        )

    def decode(self, token: str) -> dict[str, Any]:
        """Decode a JWT token using JWK set for key lookup.

        Args:
            token: The JWT string to decode.

        Returns:
            The decoded payload as a dictionary.

        Raises:
            NotAllowedException: If no JWK service, no kid in token,
                or no matching key found.
            ExpiredSignatureError: If the token has expired.
            JWTError: If the token is invalid.
        """
        if not self.jwk_service:
            raise NotAllowedException("No permission!")

        headers = jwt.get_unverified_headers(token)
        kid = headers.get("kid", "")
        if not kid:
            raise NotAllowedException("No permission!")

        claims = jwt.get_unverified_claims(token)
        for key in filter(
            lambda k: k.id == kid,
            self.jwk_service.get_jwks(issuer=claims["iss"], kid=kid),
        ):
            return jwt.decode(
                token,
                key.public_key,
                algorithms=[self.algorithm],
                issuer=self.issuer,
                audience=self.audience,
                options=self.options,
            )

        raise NotAllowedException("No permission!")


__all__ = [
    "AsymmetricJwtTokenService",
    "ExtendedAsymmetricJwtTokenService",
]
