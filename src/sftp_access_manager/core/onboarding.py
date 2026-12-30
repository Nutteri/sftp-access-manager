"""Credential-free per-row onboarding intent shared by interactive and future import clients."""
from hashlib import sha256
from pathlib import PurePosixPath
import re
from typing import Annotated, Literal, Self

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

from sftp_access_manager.core.validators import validate_linux_group_name, validate_linux_username
from sftp_access_manager.errors.validation import ValidationError

Identifier = Annotated[str, Field(pattern=r"^[a-zA-Z0-9_-]{1,64}$")]
Login = Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.@-]{0,254}$")]
Policy = Literal["automatic", "manual"]
Permission = Literal["read", "write"]


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


def safe_path(path: str) -> str:
    if (str(PurePosixPath(path)) != path or not path.startswith("/") or path.startswith("//")
            or any(not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,254}", part)
                   for part in path.split("/")[1:])):
        raise ValueError("Expected a canonical SFTP path")
    return path


FOLDER_IDENTITY = "sftpm-worker"
FOLDER_MODE = 0o700


class Defaults(Input):
    parent: str = Field(default="/data", max_length=1024)
    owner: str | None = None
    group: str | None = None
    mode: Literal["0700", "0750"] = "0700"
    enrollment_policy: Policy = "automatic"

    @model_validator(mode="after")
    def check(self) -> Self:
        if self.parent != "/":
            safe_path(self.parent)
        if (self.owner is None) != (self.group is None):
            raise ValueError("Configure owner and group together")
        try:
            if self.owner is not None and self.group is not None and (self.owner, self.group) != (FOLDER_IDENTITY, FOLDER_IDENTITY):
                validate_linux_username(self.owner)
                validate_linux_group_name(self.group)
        except ValidationError as exc:
            raise ValueError("Invalid default ownership") from exc
        return self


class Access(Input):
    folder_id: Identifier | None = None
    new_path: str | None = Field(default=None, max_length=2048)
    permission: Permission
    expires_at: AwareDatetime | None = None
    role_id: Identifier | None = None

    @model_validator(mode="after")
    def check(self) -> Self:
        if bool(self.folder_id) == (self.new_path is not None):
            raise ValueError("Choose one existing folder or new path")
        if self.new_path is not None:
            safe_path(self.new_path)
        return self


class Intent(Input):
    provisioning_policy: Literal['generate', 'import', 'choice'] | None = None
    person_id: Identifier | None = None
    new_person: Login | None = None
    enrollment_policy: Policy | None = None
    target_id: Identifier | None = None
    new_target: str | None = Field(default=None, min_length=1, max_length=32)
    entitlement_expires_at: AwareDatetime | None = None
    access: list[Access] = Field(default_factory=list, max_length=100)
    justification: str | None = Field(default=None, min_length=1, max_length=500)

    @model_validator(mode="after")
    def check(self) -> Self:
        if self.person_id and (self.new_person or self.enrollment_policy or self.provisioning_policy):
            raise ValueError("An existing end user retains their policy")
        if self.target_id and self.new_target:
            raise ValueError("Select one target")
        if self.new_target:
            try:
                validate_linux_username(self.new_target)
            except ValidationError as exc:
                raise ValueError("Invalid target username") from exc
        return self


def suggest(label: str, suffix: str, limit: int, occupied: set[str], context: str) -> str:
    stem = re.sub("[^a-z0-9_-]+", "_", label.lower()).strip("_-") or "access"
    if not stem[0].isalpha() or stem.startswith("sftpm-"):
        stem = "u_" + stem
    for attempt in range(100):
        tag = "" if not attempt else "_" + sha256(f"{context}:{attempt}".encode()).hexdigest()[:8]
        candidate = stem[:limit - len(tag + suffix)] + tag + suffix
        if candidate not in occupied:
            return candidate
    raise ValueError("Name unavailable")
