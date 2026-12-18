"""Pydantic schemas for the Intentionally Imperfect Student Management API."""

from pydantic import BaseModel, Field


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
    """DELIBERATE GAP (REQ-002): omits email format and age >= 16 validation."""

    name: str
    email: str
    age: int


class StudentUpdateRequest(BaseModel):
    name: str | None = None
    email: str | None = None
    age: int | None = None


class StudentResponse(BaseModel):
    id: str
    name: str
    email: str
    age: int
    status: str
