"""Validation exception types."""

from sftp_access_manager.errors.base import SftpAccessManagerError


class ValidationError(SftpAccessManagerError):
    """Raised when input or desired policy fails validation."""

