"""Fractal Tokens provides a flexible way to generate and verify JWT tokens for your Python applications."""

from fractal_tokens.exceptions import (
    InvalidPayloadException,
    NoPrivateKeyException,
    NoPublicKeyException,
    NotAllowedException,
    NotImplementedException,
    TokenExpiredException,
    TokenInvalidException,
)
from fractal_tokens.services.generic import TokenPayload, TokenService
from fractal_tokens.services.jwt import JwtTokenService
from fractal_tokens.services.jwt.asymmetric import AsymmetricJwtTokenService
from fractal_tokens.services.jwt.symmetric import SymmetricJwtTokenService
from fractal_tokens.settings import (
    ACCESS_TOKEN_EXPIRATION_SECONDS,
    REFRESH_TOKEN_EXPIRATION_SECONDS,
)


__version__ = "1.4.4"

__all__ = [
    # Core classes
    "TokenPayload",
    "TokenService",
    "JwtTokenService",
    "SymmetricJwtTokenService",
    "AsymmetricJwtTokenService",
    # Exceptions
    "TokenExpiredException",
    "TokenInvalidException",
    "InvalidPayloadException",
    "NotAllowedException",
    "NoPrivateKeyException",
    "NoPublicKeyException",
    "NotImplementedException",
    # Settings
    "ACCESS_TOKEN_EXPIRATION_SECONDS",
    "REFRESH_TOKEN_EXPIRATION_SECONDS",
]
