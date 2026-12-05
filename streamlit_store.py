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
    CheckConstraint(
        "role IN ('student', 'admin', 'professor')",
        name="ck_users_role",
    ),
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
    Column("viewed_at", DateTime),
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
    migrate_schema(engine)
    return engine


def migrate_schema(engine: Engine) -> None:
    if engine.dialect.name == "sqlite":
        _migrate_sqlite(engine)
    elif engine.dialect.name == "postgresql":
        _migrate_postgresql(engine)


def _migrate_sqlite(engine: Engine) -> None:
    with engine.connect() as connection:
        user_schema = connection.exec_driver_sql(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'users'"
        ).scalar_one()
        connection.commit()

    if "professor" not in user_schema.lower():
        raw_connection = engine.raw_connection()
        cursor = raw_connection.cursor()
        try:
            cursor.execute("PRAGMA foreign_keys=OFF")
            cursor.execute("BEGIN")
            cursor.execute(
                """
                CREATE TABLE users_new (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    full_name VARCHAR(120) NOT NULL,
                    email VARCHAR(320) NOT NULL UNIQUE,
                    password_hash VARCHAR(255) NOT NULL,
                    verified BOOLEAN NOT NULL DEFAULT 0,
                    role VARCHAR(20) NOT NULL DEFAULT 'student'
                        CHECK (role IN ('student', 'admin', 'professor')),
                    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            cursor.execute(
                """
                INSERT INTO users_new (id, full_name, email, password_hash,
                                       verified, role, created_at)
                SELECT id, full_name, email, password_hash, verified, role, created_at
                FROM users
                """
            )
            cursor.execute("DROP TABLE users")
            cursor.execute("ALTER TABLE users_new RENAME TO users")
            raw_connection.commit()
        finally:
            raw_connection.rollback()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()
            raw_connection.close()

    with engine.begin() as connection:
        columns = {
            row[1]
            for row in connection.exec_driver_sql("PRAGMA table_info(study_requests)")
        }
        if "viewed_at" not in columns:
            connection.exec_driver_sql(
                "ALTER TABLE study_requests ADD COLUMN viewed_at DATETIME"
            )
        connection.exec_driver_sql(
            """UPDATE study_requests SET viewed_at = updated_at
               WHERE status IN ('approved', 'rejected') AND viewed_at IS NULL"""
        )


def _migrate_postgresql(engine: Engine) -> None:
    with engine.begin() as connection:
        constraints = connection.execute(
            text(
                """SELECT conname, pg_get_constraintdef(oid) AS definition
                   FROM pg_constraint
                   WHERE conrelid = 'users'::regclass AND contype = 'c'"""
            )
        ).mappings().all()
        role_constraints = [
            item
            for item in constraints
            if "role" in item["definition"].lower()
        ]
        if not any(
            "professor" in item["definition"].lower()
            for item in role_constraints
        ):
            preparer = engine.dialect.identifier_preparer
            for item in role_constraints:
                name = preparer.quote(item["conname"])
                connection.exec_driver_sql(
                    "ALTER TABLE users DROP CONSTRAINT {}".format(name)
                )
            connection.exec_driver_sql(
                """ALTER TABLE users ADD CONSTRAINT ck_users_role
                   CHECK (role IN ('student', 'admin', 'professor'))"""
            )

        has_viewed_at = connection.execute(
            text(
                """SELECT 1 FROM information_schema.columns
                   WHERE table_schema = current_schema()
                     AND table_name = 'study_requests'
                     AND column_name = 'viewed_at'"""
            )
        ).first()
        if not has_viewed_at:
            connection.exec_driver_sql(
                "ALTER TABLE study_requests ADD COLUMN viewed_at TIMESTAMP"
            )
        connection.exec_driver_sql(
            """UPDATE study_requests SET viewed_at = updated_at
               WHERE status IN ('approved', 'rejected') AND viewed_at IS NULL"""
        )
