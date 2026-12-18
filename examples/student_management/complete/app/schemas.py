"""Pydantic request and response schemas for the Complete Student Management API."""

from pydantic import BaseModel, Field, field_validator


class UserRegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=6, max_length=128)


class UserRegisterResponse(BaseModel):
    user_id: str
    username: str


class UserLoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class StudentCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    email: str = Field(min_length=3, max_length=254)
    age: int = Field(ge=16, le=120)

    @field_validator("name")
    @classmethod
    def _non_blank_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("name must not be blank.")
        return cleaned

    @field_validator("email")
    @classmethod
    def _valid_email(cls, value: str) -> str:
        cleaned = value.strip()
        if "@" not in cleaned or "." not in cleaned.split("@", 1)[-1]:
            raise ValueError("email must be a valid email address.")
        return cleaned


class StudentUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    email: str | None = Field(default=None, min_length=3, max_length=254)
    age: int | None = Field(default=None, ge=16, le=120)

    @field_validator("email")
    @classmethod
    def _valid_email_if_set(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if "@" not in cleaned or "." not in cleaned.split("@", 1)[-1]:
            raise ValueError("email must be a valid email address.")
        return cleaned


class StudentResponse(BaseModel):
    id: str
    name: str
    email: str
    age: int
    status: str
