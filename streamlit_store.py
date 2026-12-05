from pathlib import Path

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    MetaData,
    String,
    Table,
    UniqueConstraint,
    create_engine,
    event,
    func,
    text,
)
from sqlalchemy.engine import Engine, URL


metadata = MetaData()

users = Table(
    "users",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("full_name", String(120), nullable=False),
    Column("email", String(320), nullable=False, unique=True),
    Column("password_hash", String(255), nullable=False),
    Column("verified", Boolean, nullable=False, server_default=text("false")),
    Column("role", String(20), nullable=False, server_default=text("'student'")),
    Column("created_at", DateTime, nullable=False, server_default=func.current_timestamp()),
    CheckConstraint("role IN ('student', 'admin')", name="ck_users_role"),
)

study_requests = Table(
    "study_requests",
    metadata,
    Column("id", Integer, primary_key=True, autoincrement=True),
    Column("user_id", Integer, ForeignKey("users.id"), nullable=False),
    Column("student_code", String(40), nullable=False),
    Column("program", String(120), nullable=False),
    Column("academic_period", String(80), nullable=False),
    Column("purpose", String(500), nullable=False),
    Column("status", String(20), nullable=False, server_default=text("'pending'")),
    Column("admin_note", String(500), nullable=False, server_default=text("''")),
    Column("certificate_number", String(40), unique=True),
    Column("reviewed_by", Integer, ForeignKey("users.id")),
    Column("created_at", DateTime, nullable=False, server_default=func.current_timestamp()),
    Column("updated_at", DateTime, nullable=False, server_default=func.current_timestamp()),
    CheckConstraint(
        "status IN ('pending', 'approved', 'rejected')",
        name="ck_study_requests_status",
    ),
)

email_tokens = Table(
    "email_tokens",
    metadata,
    Column("token_hash", String(64), primary_key=True),
    Column("email", String(320), nullable=False),
    Column("purpose", String(20), nullable=False),
    Column("created_at", DateTime, nullable=False, server_default=func.current_timestamp()),
    UniqueConstraint("email", "purpose", name="uq_email_tokens_email_purpose"),
    CheckConstraint("purpose IN ('verify', 'reset')", name="ck_email_tokens_purpose"),
)


def create_database_engine(database_url: str | None = None) -> Engine:
    if database_url:
        if database_url.startswith("postgres://"):
            database_url = database_url.replace(
                "postgres://", "postgresql+psycopg://", 1
            )
        elif database_url.startswith("postgresql://"):
            database_url = database_url.replace(
                "postgresql://", "postgresql+psycopg://", 1
            )
        engine = create_engine(database_url, pool_pre_ping=True)
    else:
        database_path = Path(__file__).resolve().parent / "instance" / "senati_constancias.sqlite"
        database_path.parent.mkdir(parents=True, exist_ok=True)
        url = URL.create("sqlite", database=str(database_path))
        engine = create_engine(
            url,
            connect_args={"check_same_thread": False},
            pool_pre_ping=True,
        )

    if engine.dialect.name == "sqlite":
        @event.listens_for(engine, "connect")
        def enable_foreign_keys(connection, _record):
            cursor = connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

    metadata.create_all(engine)
    return engine
