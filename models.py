from enum import Enum

from pydantic import BaseModel, Field


class UserBase(BaseModel):
    username: str


class User(UserBase):
    password: str


class UserInDB(UserBase):
    hashed_password: str


class Role(str, Enum):
    admin = "admin"
    user = "user"
    guest = "guest"


class UserRegisterBody(BaseModel):
    username: str
    password: str
    role: Role = Role.guest


class UserLoginBody(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class TodoCreate(BaseModel):
    title: str
    description: str


class TodoUpdate(BaseModel):
    title: str
    description: str
    completed: bool


class TodoOut(BaseModel):
    id: int
    title: str
    description: str
    completed: bool


class RbacItemCreate(BaseModel):
    title: str


class RbacItemUpdate(BaseModel):
    title: str
