"""FastAPI entrypoint for the Intentionally Imperfect Student Management API."""

from fastapi import Depends, FastAPI, Header, HTTPException, Response, status

from examples.student_management.intentionally_imperfect.app.schemas import (
    StudentCreateRequest,
    StudentResponse,
    StudentUpdateRequest,
    TokenResponse,
    UserLoginRequest,
    UserRegisterRequest,
    UserRegisterResponse,
)
from examples.student_management.intentionally_imperfect.app.store import ImperfectStudentStore


def create_app() -> FastAPI:
    """Create the intentionally imperfect FastAPI app for FeatureGuard demonstration."""
    app = FastAPI(title="Student Management API (Intentionally Imperfect)", version="0.1.0")
    store = ImperfectStudentStore()

    def require_auth(authorization: str | None = Header(default=None)) -> str:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unauthorized")
        token = authorization.removeprefix("Bearer ").strip()
        user_id = store.verify_token(token)
        if user_id is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")
        return user_id

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/auth/register", response_model=UserRegisterResponse, status_code=status.HTTP_201_CREATED)
    def register_user(payload: UserRegisterRequest) -> UserRegisterResponse:
        try:
            user = store.register_user(payload.username, payload.password)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
        return UserRegisterResponse(user_id=user.user_id, username=user.username)

    @app.post("/auth/login", response_model=TokenResponse)
    def login_user(payload: UserLoginRequest) -> TokenResponse:
        token = store.authenticate(payload.username, payload.password)
        if token is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
        return TokenResponse(access_token=token, token_type="bearer")

    @app.post("/students", response_model=StudentResponse, status_code=status.HTTP_201_CREATED)
    def create_student(
        payload: StudentCreateRequest,
        _user_id: str = Depends(require_auth),
    ) -> StudentResponse:
        rec = store.create_student(payload.name, payload.email, payload.age)
        return StudentResponse(id=rec.id, name=rec.name, email=rec.email, age=rec.age, status=rec.status)

    @app.get("/students/{student_id}", response_model=StudentResponse)
    def get_student(
        student_id: str,
        _user_id: str = Depends(require_auth),
    ) -> StudentResponse:
        rec = store.get_student(student_id)
        if rec is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Student not found")
        return StudentResponse(id=rec.id, name=rec.name, email=rec.email, age=rec.age, status=rec.status)

    @app.put("/students/{student_id}", response_model=StudentResponse)
    def update_student(
        student_id: str,
        payload: StudentUpdateRequest,
        _user_id: str = Depends(require_auth),
    ) -> StudentResponse:
        rec = store.update_student(
            student_id,
            name=payload.name,
            email=payload.email,
            age=payload.age,
        )
        if rec is None:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Student not found")
        return StudentResponse(id=rec.id, name=rec.name, email=rec.email, age=rec.age, status=rec.status)

    @app.delete("/students/{student_id}", status_code=status.HTTP_204_NO_CONTENT)
    def delete_student(
        student_id: str,
        _user_id: str = Depends(require_auth),
    ) -> Response:
        """Route appears implemented statically and returns 204, but leaves record intact."""
        existed = store.delete_student(student_id)
        if not existed:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Student not found")
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    return app


app = create_app()
