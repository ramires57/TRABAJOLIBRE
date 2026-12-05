import os
import tempfile
import unittest
from unittest.mock import patch

from sqlalchemy import URL, insert, select
from werkzeug.security import check_password_hash, generate_password_hash

import streamlit_app
from streamlit_store import create_database_engine, users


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


if __name__ == "__main__":
    unittest.main()
