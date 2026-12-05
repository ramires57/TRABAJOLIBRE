import os
import tempfile
import unittest
from unittest.mock import patch

from sqlalchemy import URL, insert, select
from werkzeug.security import check_password_hash, generate_password_hash

import streamlit_app
from streamlit_store import create_database_engine, study_requests, users


class StreamlitTokenTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        database_path = os.path.join(self.temp_dir.name, "auth.sqlite")
        self.engine = create_database_engine(
            URL.create("sqlite", database=database_path).render_as_string(
                hide_password=False
            )
        )
        with self.engine.begin() as connection:
            connection.execute(
                insert(users).values(
                    full_name="Estudiante de Prueba",
                    email="student@example.pe",
                    password_hash=generate_password_hash("old-password"),
                    verified=False,
                    role="student",
                )
            )
        self.secrets_patch = patch.object(streamlit_app.st, "secrets", {})
        self.secrets_patch.start()
        self.addCleanup(self.secrets_patch.stop)

    def tearDown(self):
        self.engine.dispose()
        self.temp_dir.cleanup()

    @patch.dict(os.environ, {"SECRET_KEY": "streamlit-test-secret"})
    def test_verification_token_is_single_use(self):
        token = streamlit_app.create_action_token(
            self.engine, "student@example.pe", "verify"
        )

        self.assertTrue(streamlit_app.verify_action_token(self.engine, token))
        self.assertFalse(streamlit_app.verify_action_token(self.engine, token))
        with self.engine.connect() as connection:
            user = connection.execute(
                select(users.c.verified).where(users.c.email == "student@example.pe")
            ).scalar_one()
        self.assertTrue(user)

    @patch.dict(os.environ, {"SECRET_KEY": "streamlit-test-secret"})
    def test_password_reset_token_is_single_use(self):
        token = streamlit_app.create_action_token(
            self.engine, "student@example.pe", "reset"
        )

        self.assertTrue(
            streamlit_app.reset_password_with_token(
                self.engine, token, "new-password"
            )
        )
        self.assertFalse(
            streamlit_app.reset_password_with_token(
                self.engine, token, "another-password"
            )
        )
        with self.engine.connect() as connection:
            password_hash = connection.execute(
                select(users.c.password_hash).where(
                    users.c.email == "student@example.pe"
                )
            ).scalar_one()
        self.assertTrue(check_password_hash(password_hash, "new-password"))

    @patch.dict(
        os.environ,
        {
            "PROFESSOR_EMAIL": "professor@example.pe",
            "PROFESSOR_PASSWORD": "secure-password",
            "PROFESSOR_NAME": "Docente SENATI",
        },
    )
    def test_bootstrap_creates_professor_account(self):
        self.assertTrue(streamlit_app.bootstrap_professor(self.engine))
        with self.engine.connect() as connection:
            professor = connection.execute(
                select(users).where(users.c.email == "professor@example.pe")
            ).mappings().one()
        self.assertEqual(professor["role"], "professor")
        self.assertEqual(professor["full_name"], "Docente SENATI")

    def test_opening_pending_request_marks_it_as_read(self):
        with self.engine.begin() as connection:
            request_id = connection.execute(
                insert(study_requests).values(
                    user_id=1,
                    student_code="20261234",
                    program="Mecánica",
                    academic_period="2026-I",
                    purpose="Constancia de estudios",
                )
            ).inserted_primary_key[0]

        streamlit_app.mark_request_viewed(self.engine, request_id)
        with self.engine.connect() as connection:
            viewed_at = connection.execute(
                select(study_requests.c.viewed_at).where(
                    study_requests.c.id == request_id
                )
            ).scalar_one()

        self.assertIsNotNone(viewed_at)

    def test_student_status_distinguishes_unread_and_read_requests(self):
        request = {"status": "pending", "viewed_at": None}
        self.assertEqual(
            streamlit_app.student_request_status(request),
            "Pendiente · Sin leer",
        )
        request["viewed_at"] = "2026-01-01 10:00:00"
        self.assertEqual(
            streamlit_app.student_request_status(request),
            "Leída · En revisión",
        )


if __name__ == "__main__":
    unittest.main()
