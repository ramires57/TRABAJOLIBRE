import hashlib
import os
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import urlparse

from werkzeug.security import generate_password_hash

from app import create_app, make_token


class CertificateWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.app = create_app(
            {
                "TESTING": True,
                "WTF_CSRF_ENABLED": False,
                "SECRET_KEY": "test-secret-key",
                "DATABASE": os.path.join(self.temp_dir.name, "test.sqlite"),
                "SMTP_HOST": "smtp.example.pe",
                "SMTP_PORT": 587,
                "SMTP_USERNAME": "test-user",
                "SMTP_PASSWORD": "test-password",
                "SMTP_USE_TLS": True,
                "MAIL_FROM": "constancias@example.pe",
                "PUBLIC_BASE_URL": "https://constancias.example.pe",
            }
        )
        self.client = self.app.test_client()
        smtp_patcher = patch("app.smtplib.SMTP")
        self.smtp = smtp_patcher.start()
        self.addCleanup(smtp_patcher.stop)
        with self.app.app_context():
            from app import get_db

            get_db().execute(
                """INSERT INTO users (full_name, email, password_hash, verified)
                   VALUES (?, ?, ?, 1)""",
                ("Estudiante de Prueba", "student@example.pe", generate_password_hash("password123")),
            )
            get_db().commit()
            admin_result = self.app.test_cli_runner().invoke(
                args=[
                    "create-admin",
                    "--email",
                    "admin@example.pe",
                    "--name",
                    "Administración",
                    "--password",
                    "adminpass123",
                ]
            )
            self.assertEqual(admin_result.exit_code, 0, admin_result.output)

    def tearDown(self):
        self.temp_dir.cleanup()

    def login(self, email, password):
        return self.client.post(
            "/ingresar",
            data={"email": email, "password": password},
            follow_redirects=True,
        )

    def test_student_request_admin_approval_and_pdf_download(self):
        self.login("student@example.pe", "password123")
        response = self.client.post(
            "/solicitudes/nueva",
            data={
                "student_code": "20261234",
                "program": "Mecánica de mantenimiento",
                "academic_period": "2026-I",
                "purpose": "Trámite personal",
            },
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)

        with self.app.app_context():
            from app import get_db

            request_id = get_db().execute(
                "SELECT id FROM study_requests"
            ).fetchone()["id"]

        self.client.post("/salir")
        self.login("admin@example.pe", "adminpass123")
        response = self.client.post(
            "/solicitudes/{}/revision".format(request_id),
            data={"decision": "approved", "admin_note": ""},
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"SENATI-", response.data)

        response = self.client.get(
            "/solicitudes/{}/constancia.pdf".format(request_id)
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, "application/pdf")
        self.assertTrue(response.data.startswith(b"%PDF"))
        self.assertEqual(
            self.smtp.return_value.__enter__.return_value.send_message.call_count, 2
        )

    def test_registration_sends_verification_link_to_configured_mailer(self):
        response = self.client.post(
            "/registro",
            data={
                "full_name": "Nueva Estudiante",
                "email": "new.student@example.pe",
                "password": "secure-pass-123",
            },
        )
        self.assertEqual(response.status_code, 302)
        sent_message = (
            self.smtp.return_value.__enter__.return_value.send_message.call_args.args[0]
        )
        self.assertEqual(sent_message["To"], "new.student@example.pe")
        body = sent_message.get_body(preferencelist=("plain",)).get_content()
        verification_url = next(
            line for line in body.splitlines() if "/verificar/" in line
        )
        self.assertTrue(verification_url.startswith("https://constancias.example.pe/"))
        verification_path = urlparse(verification_url).path
        verified = self.client.get(verification_path)
        self.assertEqual(verified.status_code, 302)

        with self.app.app_context():
            from app import get_db

            user = get_db().execute(
                "SELECT verified FROM users WHERE email = ?",
                ("new.student@example.pe",),
            ).fetchone()
            self.assertEqual(user["verified"], 1)

    def test_verification_link_can_only_be_used_once(self):
        with self.app.app_context():
            from app import get_db

            token = make_token("student@example.pe", "verify")
            get_db().execute(
                "INSERT INTO email_tokens (token_hash, email, purpose) VALUES (?, ?, ?)",
                (hashlib.sha256(token.encode()).hexdigest(), "student@example.pe", "verify"),
            )
            get_db().commit()

        first = self.client.get("/verificar/{}".format(token))
        self.assertEqual(first.status_code, 302)
        second = self.client.get("/verificar/{}".format(token))
        self.assertEqual(second.status_code, 302)
        self.assertIn("/reenviar-verificacion", second.headers["Location"])

        with self.app.app_context():
            from app import get_db

            user = get_db().execute(
                "SELECT verified FROM users WHERE email = ?",
                ("student@example.pe",),
            ).fetchone()
            self.assertEqual(user["verified"], 1)


if __name__ == "__main__":
    unittest.main()
