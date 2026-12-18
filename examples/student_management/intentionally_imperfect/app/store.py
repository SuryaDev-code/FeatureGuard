"""In-memory store with deliberate deletion defect for REQ-003 demonstration."""

from dataclasses import dataclass
import hashlib
import secrets


@dataclass
class UserRecord:
    user_id: str
    username: str
    password_hash: str


@dataclass
class StudentRecord:
    id: str
    name: str
    email: str
    age: int
    status: str = "active"


class ImperfectStudentStore:
    """In-memory store where delete_student deliberately leaves the record intact."""

    def __init__(self) -> None:
        self._users: dict[str, UserRecord] = {}
        self._tokens: dict[str, str] = {}
        self._students: dict[str, StudentRecord] = {}
        self._user_seq = 0
        self._student_seq = 0

    @staticmethod
    def _hash_password(password: str) -> str:
        return hashlib.sha256(password.encode("utf-8")).hexdigest()

    def register_user(self, username: str, password: str) -> UserRecord:
        if username in self._users:
            raise ValueError(f"User {username!r} already exists.")
        self._user_seq += 1
        rec = UserRecord(
            user_id=f"USR-{self._user_seq:03d}",
            username=username,
            password_hash=self._hash_password(password),
        )
        self._users[username] = rec
        return rec

    def authenticate(self, username: str, password: str) -> str | None:
        rec = self._users.get(username)
        if rec is None or rec.password_hash != self._hash_password(password):
            return None
        token = f"tok_{secrets.token_urlsafe(16)}"
        self._tokens[token] = rec.user_id
        return token

    def verify_token(self, token: str) -> str | None:
        return self._tokens.get(token)

    def create_student(self, name: str, email: str, age: int) -> StudentRecord:
        self._student_seq += 1
        rec = StudentRecord(
            id=f"STU-{self._student_seq:03d}",
            name=name,
            email=email,
            age=age,
            status="active",
        )
        self._students[rec.id] = rec
        return rec

    def get_student(self, student_id: str) -> StudentRecord | None:
        return self._students.get(student_id)

    def update_student(
        self,
        student_id: str,
        *,
        name: str | None = None,
        email: str | None = None,
        age: int | None = None,
    ) -> StudentRecord | None:
        rec = self._students.get(student_id)
        if rec is None:
            return None
        if name is not None:
            rec.name = name
        if email is not None:
            rec.email = email
        if age is not None:
            rec.age = age
        return rec

    def delete_student(self, student_id: str) -> bool:
        """DELIBERATE GAP (REQ-003): reports deletion succeeded without removing the record."""
        return student_id in self._students
