"""Generic token service base classes."""

from __future__ import annotations

import uuid
from abc import abstractmethod
from calendar import timegm
from dataclasses import asdict, dataclass, fields
from datetime import datetime, timezone
from typing import Any, Generic, TypeVar

from fractal_tokens.exceptions import InvalidPayloadException
from fractal_tokens.settings import (
    ACCESS_TOKEN_EXPIRATION_SECONDS,
    REFRESH_TOKEN_EXPIRATION_SECONDS,
)


@dataclass
class TokenPayload:
    """Base token payload with standard JWT claims.

    Attributes:
        iss: Issuer - identifies the principal that issued the JWT
        aud: Audience - identifies the recipients the JWT is intended for
        sub: Subject - identifies the principal that is the subject of the JWT
        exp: Expiration Time - identifies the expiration time after which the JWT must not be accepted
        nbf: Not Before - identifies the time before which the JWT must not be accepted
        iat: Issued At - identifies the time at which the JWT was issued
        jti: JWT ID - provides a unique identifier for the JWT
        typ: Type - custom claim indicating token type (access, refresh, etc.)
    """

    iss: str  # Issuer
    aud: str  # Audience
    sub: str  # Subject
    exp: int  # Expiration Time
    nbf: int  # Not Before
    iat: int  # Issued At
    jti: str  # JWT ID
    typ: str  # Type of token (custom)


TokenPayloadT = TypeVar("TokenPayloadT", bound=TokenPayload)


class TokenService(Generic[TokenPayloadT]):
    """Abstract base class for token services.

    This class provides the interface for generating and verifying tokens.
    Subclasses should implement the abstract methods for specific token types
    (e.g., JWT with symmetric or asymmetric encryption).

    Type Parameters:
        TokenPayloadT: The token payload class, must be a subclass of TokenPayload.
    """

    token_payload_cls: type[TokenPayload]

    def __init__(
        self,
        token_payload_cls: type[TokenPayload] | None = None,
        *args: Any,
        **kwargs: Any,
    ) -> None:
        """Initialize the token service.

        Args:
            token_payload_cls: The class to use for token payloads.
                If not provided, defaults to TokenPayload.
        """
        if not hasattr(self, "token_payload_cls"):
            if token_payload_cls is None:
                token_payload_cls = TokenPayload
            self.token_payload_cls = token_payload_cls

    @abstractmethod
    def generate(
        self,
        payload: dict[str, Any],
        token_type: str = "access",
        seconds_valid: int = ACCESS_TOKEN_EXPIRATION_SECONDS,
    ) -> str:
        """Generate a token from the given payload.

        Args:
            payload: Dictionary of claims to include in the token.
            token_type: Type of token (e.g., "access", "refresh").
            seconds_valid: Number of seconds the token should be valid.

        Returns:
            The generated token string.
        """
        raise NotImplementedError

    def _prepare(
        self,
        payload: dict[str, Any],
        token_type: str,
        seconds_valid: int,
        issuer: str,
        audience: str,
    ) -> dict[str, Any]:
        """Prepare the payload with standard JWT claims.

        Args:
            payload: The payload to prepare.
            token_type: Type of token.
            seconds_valid: Token validity in seconds.
            issuer: Token issuer.
            audience: Token audience.

        Returns:
            The prepared payload with standard claims added.

        Raises:
            InvalidPayloadException: If payload contains unknown fields.
        """
        # Get valid field names from the payload class
        valid_fields = {f.name for f in fields(self.token_payload_cls)}

        # Check that payload fields are known to the payload class
        unknown_fields = set(payload.keys()) - valid_fields
        if unknown_fields and payload:
            # Only validate if there are payload fields that don't match
            payload_contract = set(payload.keys()) & valid_fields
            if not payload_contract and payload:
                raise InvalidPayloadException(
                    f"The supplied payload fields ({set(payload.keys())}) are not known to "
                    f"'{self.token_payload_cls}' ({valid_fields})"
                )

        utcnow = timegm(datetime.now(timezone.utc).utctimetuple())

        if not seconds_valid:
            seconds_valid = (
                REFRESH_TOKEN_EXPIRATION_SECONDS
                if token_type == "refresh"
                else ACCESS_TOKEN_EXPIRATION_SECONDS
            )

        # Create base payload with standard claims
        base_payload = asdict(
            TokenPayload(
                iat=utcnow,
                nbf=utcnow,
                jti=str(uuid.uuid4()),
                iss=issuer,
                aud=audience,
                exp=utcnow + seconds_valid,
                typ=token_type,
                sub=payload.get("sub", ""),
            )
        )

        # Merge with custom payload (custom payload takes precedence for sub)
        base_payload.update(payload)
        return base_payload

    @abstractmethod
    def verify(self, token: str, *, typ: str = "access") -> TokenPayloadT:
        """Verify a token and return its payload.

        Args:
            token: The token string to verify.
            typ: Expected token type.

        Returns:
            The verified token payload.

        Raises:
            TokenExpiredException: If the token has expired.
            TokenInvalidException: If the token is invalid.
        """
        raise NotImplementedError

    @abstractmethod
    def decode(self, token: str) -> dict[str, Any]:
        """Decode a token without verification.

        Args:
            token: The token string to decode.

        Returns:
            The decoded payload as a dictionary.
        """
        raise NotImplementedError

    @abstractmethod
    def get_unverified_claims(self, token: str) -> dict[str, Any]:
        """Get claims from a token without verification.

        This is useful for inspecting tokens before full verification,
        for example to get the token type or subject.

        Args:
            token: The token string.

        Returns:
            The token claims as a dictionary.
        """
        raise NotImplementedError
