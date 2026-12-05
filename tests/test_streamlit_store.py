import os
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


if __name__ == "__main__":
    unittest.main()
