import os
import sqlite3
import tempfile
import unittest

from sqlalchemy import URL, insert, select
from werkzeug.security import generate_password_hash

from streamlit_store import create_database_engine, email_tokens, study_requests, users


class StreamlitStorageTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        database_path = os.path.join(self.temp_dir.name, "streamlit.sqlite")
        self.engine = create_database_engine(
            URL.create("sqlite", database=database_path).render_as_string(
                hide_password=False
            )
        )

    def tearDown(self):
        self.engine.dispose()
        self.temp_dir.cleanup()

    def test_schema_persists_accounts_requests_and_one_time_tokens(self):
        with self.engine.begin() as connection:
            user_id = connection.execute(
                insert(users).values(
                    full_name="Estudiante de Prueba",
                    email="student@example.pe",
                    password_hash=generate_password_hash("password123"),
                    verified=True,
                    role="student",
                )
            ).inserted_primary_key[0]
            request_id = connection.execute(
                insert(study_requests).values(
                    user_id=user_id,
                    student_code="20261234",
                    program="Mecánica",
                    academic_period="2026-I",
                    purpose="Trámite personal",
                )
            ).inserted_primary_key[0]
            connection.execute(
                insert(email_tokens).values(
                    token_hash="a" * 64,
                    email="student@example.pe",
                    purpose="reset",
                )
            )

        with self.engine.connect() as connection:
            account = connection.execute(
                select(users).where(users.c.id == user_id)
            ).mappings().one()
            request_record = connection.execute(
                select(study_requests).where(study_requests.c.id == request_id)
            ).mappings().one()
            token = connection.execute(
                select(email_tokens).where(email_tokens.c.email == account["email"])
            ).mappings().one()

        self.assertTrue(account["verified"])
        self.assertEqual(request_record["status"], "pending")
        self.assertEqual(token["purpose"], "reset")

    def test_existing_sqlite_schema_migrates_teacher_role_and_read_state(self):
        legacy_path = os.path.join(self.temp_dir.name, "legacy.sqlite")
        legacy = sqlite3.connect(legacy_path)
        legacy.executescript(
            """
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                verified INTEGER NOT NULL DEFAULT 0,
                role TEXT NOT NULL DEFAULT 'student'
                    CHECK (role IN ('student', 'admin')),
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE study_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id),
                student_code TEXT NOT NULL,
                program TEXT NOT NULL,
                academic_period TEXT NOT NULL,
                purpose TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending', 'approved', 'rejected')),
                admin_note TEXT NOT NULL DEFAULT '',
                certificate_number TEXT UNIQUE,
                reviewed_by INTEGER REFERENCES users(id),
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            INSERT INTO users (full_name, email, password_hash, verified)
            VALUES ('Student', 'student@example.pe', 'hash', 1);
            INSERT INTO study_requests
                (user_id, student_code, program, academic_period, purpose, status)
            VALUES (1, 'OLD-1', 'Mecánica', '2026-I', 'Muestra', 'pending');
            """
        )
        legacy.commit()
        legacy.close()

        engine = create_database_engine(
            URL.create("sqlite", database=legacy_path).render_as_string(
                hide_password=False
            )
        )
        try:
            with engine.begin() as connection:
                professor_id = connection.execute(
                    insert(users).values(
                        full_name="Profesor",
                        email="professor@example.pe",
                        password_hash="hash",
                        verified=True,
                        role="professor",
                    )
                ).inserted_primary_key[0]
                column_names = {
                    row[1]
                    for row in connection.exec_driver_sql(
                        "PRAGMA table_info(study_requests)"
                    )
                }
                connection.execute(
                    study_requests.update()
                    .where(study_requests.c.id == 1)
                    .values(reviewed_by=professor_id)
                )
            with engine.connect() as connection:
                roles = connection.execute(
                    select(users.c.role).order_by(users.c.id)
                ).scalars().all()
                violations = connection.exec_driver_sql(
                    "PRAGMA foreign_key_check"
                ).all()
            self.assertIn("viewed_at", column_names)
            self.assertEqual(roles, ["student", "professor"])
            self.assertEqual(violations, [])
        finally:
            engine.dispose()


if __name__ == "__main__":
    unittest.main()
