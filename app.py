import os
import secrets
import smtplib
import sqlite3
import hashlib
import textwrap
from datetime import datetime
from email.message import EmailMessage
from functools import wraps
from io import BytesIO

import click
from flask import (
    Flask,
    abort,
    current_app,
    flash,
    g,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)
from flask_wtf import CSRFProtect, FlaskForm
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from werkzeug.security import check_password_hash, generate_password_hash
from wtforms import EmailField, PasswordField, StringField, SubmitField, TextAreaField
from wtforms.validators import DataRequired, Email, Length


class EmailDeliveryError(Exception):
    pass


class BaseForm(FlaskForm):
    pass


class RegisterForm(BaseForm):
    full_name = StringField(
        "Nombres y apellidos", validators=[DataRequired(), Length(max=120)]
    )
    email = EmailField("Correo electrónico", validators=[DataRequired(), Email()])
    password = PasswordField(
        "Contraseña", validators=[DataRequired(), Length(min=8, max=128)]
    )
    submit = SubmitField("Crear cuenta")


class LoginForm(BaseForm):
    email = EmailField("Correo electrónico", validators=[DataRequired(), Email()])
    password = PasswordField("Contraseña", validators=[DataRequired()])
    submit = SubmitField("Ingresar")


class EmailForm(BaseForm):
    email = EmailField("Correo electrónico", validators=[DataRequired(), Email()])
    submit = SubmitField("Continuar")


class RequestForm(BaseForm):
    student_code = StringField(
        "Código de estudiante", validators=[DataRequired(), Length(max=40)]
    )
    program = StringField(
        "Carrera o programa", validators=[DataRequired(), Length(max=120)]
    )
    academic_period = StringField(
        "Periodo académico", validators=[DataRequired(), Length(max=80)]
    )
    purpose = TextAreaField(
        "Motivo de la solicitud", validators=[DataRequired(), Length(max=500)]
    )
    submit = SubmitField("Enviar solicitud")


class ReviewForm(BaseForm):
    admin_note = TextAreaField("Observación (opcional)", validators=[Length(max=500)])
    submit = SubmitField("Guardar decisión")


class PasswordResetForm(BaseForm):
    password = PasswordField(
        "Nueva contraseña", validators=[DataRequired(), Length(min=8, max=128)]
    )
    submit = SubmitField("Actualizar contraseña")


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
        DATABASE=os.path.join(app.instance_path, "senati_constancias.sqlite"),
        SMTP_HOST=os.environ.get("SMTP_HOST", ""),
        SMTP_PORT=int(os.environ.get("SMTP_PORT", "587")),
        SMTP_USERNAME=os.environ.get("SMTP_USERNAME", ""),
        SMTP_PASSWORD=os.environ.get("SMTP_PASSWORD", ""),
        SMTP_USE_TLS=os.environ.get("SMTP_USE_TLS", "true").lower() == "true",
        MAIL_FROM=os.environ.get("MAIL_FROM", ""),
        PUBLIC_BASE_URL=os.environ.get("PUBLIC_BASE_URL", "").rstrip("/"),
        MAX_CONTENT_LENGTH=1024 * 1024,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "false").lower() == "true",
    )
    if test_config:
        app.config.update(test_config)
    CSRFProtect(app)
    os.makedirs(app.instance_path, exist_ok=True)

    @app.teardown_appcontext
    def close_db(_error=None):
        db = g.pop("db", None)
        if db is not None:
            db.close()

    with app.app_context():
        init_db()

    @app.context_processor
    def inject_user():
        return {"current_user": get_current_user()}

    @app.get("/")
    def index():
        if get_current_user():
            return redirect(url_for("dashboard"))
        return render_template("index.html")

    @app.route("/registro", methods=["GET", "POST"])
    def register():
        if get_current_user():
            return redirect(url_for("dashboard"))
        form = RegisterForm()
        if form.validate_on_submit():
            email = form.email.data.strip().lower()
            existing = get_db().execute(
                "SELECT id, verified FROM users WHERE email = ?", (email,)
            ).fetchone()
            if existing:
                if not existing["verified"]:
                    flash(
                        "Ya existe una cuenta pendiente de verificación. "
                        "Solicita un nuevo enlace de verificación.",
                        "info",
                    )
                    return redirect(url_for("resend_verification"))
                form.email.errors.append("Este correo ya tiene una cuenta.")
            else:
                db = get_db()
                cursor = db.execute(
                    """INSERT INTO users (full_name, email, password_hash)
                       VALUES (?, ?, ?)""",
                    (
                        form.full_name.data.strip(),
                        email,
                        generate_password_hash(form.password.data),
                    ),
                )
                db.commit()
                user = db.execute(
                    "SELECT * FROM users WHERE id = ?", (cursor.lastrowid,)
                ).fetchone()
                try:
                    send_account_email(user, "verify")
                    flash(
                        "Cuenta creada. Revisa tu correo para verificar tu identidad.",
                        "success",
                    )
                except EmailDeliveryError:
                    current_app.logger.exception("No se pudo enviar verificación")
                    flash(
                        "La cuenta se creó, pero no se pudo enviar el correo. "
                        "Configura el servicio de correo o intenta reenviar el enlace.",
                        "error",
                    )
                    return redirect(url_for("resend_verification"))
                return redirect(url_for("login"))
        return render_template("register.html", form=form)

    @app.route("/ingresar", methods=["GET", "POST"])
    def login():
        if get_current_user():
            return redirect(url_for("dashboard"))
        form = LoginForm()
        if form.validate_on_submit():
            email = form.email.data.strip().lower()
            user = get_db().execute(
                "SELECT * FROM users WHERE email = ?", (email,)
            ).fetchone()
            if user and check_password_hash(user["password_hash"], form.password.data):
                if not user["verified"]:
                    flash(
                        "Verifica tu correo antes de ingresar. "
                        "Puedes solicitar otro enlace aquí.",
                        "warning",
                    )
                    return redirect(url_for("resend_verification"))
                from flask import session

                session.clear()
                session["user_id"] = user["id"]
                flash("Bienvenido/a, {}.".format(user["full_name"]), "success")
                return redirect(url_for("dashboard"))
            flash("Correo o contraseña incorrectos.", "error")
        return render_template("login.html", form=form)

    @app.post("/salir")
    def logout():
        from flask import session

        session.clear()
        flash("Has cerrado sesión.", "info")
        return redirect(url_for("index"))

    @app.route("/reenviar-verificacion", methods=["GET", "POST"])
    def resend_verification():
        form = EmailForm()
        if form.validate_on_submit():
            user = get_db().execute(
                "SELECT * FROM users WHERE email = ?",
                (form.email.data.strip().lower(),),
            ).fetchone()
            if user and not user["verified"]:
                try:
                    send_account_email(user, "verify")
                    flash("Si la cuenta está pendiente, enviamos un nuevo enlace.", "info")
                except EmailDeliveryError:
                    current_app.logger.exception("No se pudo reenviar verificación")
                    flash("No se pudo enviar el correo. Inténtalo más tarde.", "error")
            else:
                flash("Si la cuenta está pendiente, enviamos un nuevo enlace.", "info")
            return redirect(url_for("login"))
        return render_template(
            "email_form.html",
            form=form,
            title="Reenviar verificación",
            intro="Ingresa el correo con el que creaste tu cuenta.",
        )

    @app.get("/verificar/<token>")
    def verify_email(token):
        email = read_token(token, "verify", max_age=24 * 60 * 60)
        if not email:
            flash("El enlace no es válido o venció. Solicita uno nuevo.", "error")
            return redirect(url_for("resend_verification"))
        db = get_db()
        db.execute("UPDATE users SET verified = 1 WHERE email = ?", (email,))
        db.execute(
            "DELETE FROM email_tokens WHERE token_hash = ?",
            (hashlib.sha256(token.encode()).hexdigest(),),
        )
        db.commit()
        flash("Correo verificado. Ya puedes ingresar.", "success")
        return redirect(url_for("login"))

    @app.route("/recuperar-contrasena", methods=["GET", "POST"])
    def forgot_password():
        form = EmailForm()
        if form.validate_on_submit():
            user = get_db().execute(
                "SELECT * FROM users WHERE email = ?",
                (form.email.data.strip().lower(),),
            ).fetchone()
            if user and user["verified"]:
                try:
                    send_account_email(user, "reset")
                except EmailDeliveryError:
                    current_app.logger.exception("No se pudo enviar recuperación")
                    flash(
                        "No se pudo enviar el correo de recuperación. "
                        "Inténtalo más tarde.",
                        "error",
                    )
                    return redirect(url_for("forgot_password"))
            flash(
                "Si existe una cuenta verificada con ese correo, recibirás "
                "instrucciones para recuperar el acceso.",
                "info",
            )
            return redirect(url_for("login"))
        return render_template(
            "email_form.html",
            form=form,
            title="Recuperar contraseña",
            intro="Te enviaremos un enlace de recuperación a tu correo.",
        )

    @app.route("/restablecer-contrasena/<token>", methods=["GET", "POST"])
    def reset_password(token):
        email = read_token(token, "reset", max_age=60 * 60)
        if not email:
            flash("El enlace no es válido o venció. Solicita uno nuevo.", "error")
            return redirect(url_for("forgot_password"))
        form = PasswordResetForm()
        if form.validate_on_submit():
            db = get_db()
            db.execute(
                "UPDATE users SET password_hash = ? WHERE email = ?",
                (generate_password_hash(form.password.data), email),
            )
            db.execute(
                "DELETE FROM email_tokens WHERE token_hash = ?",
                (hashlib.sha256(token.encode()).hexdigest(),),
            )
            db.commit()
            flash("Contraseña actualizada. Ya puedes ingresar.", "success")
            return redirect(url_for("login"))
        return render_template("reset_password.html", form=form)

    @app.get("/solicitudes")
    @login_required
    def dashboard():
        user = get_current_user()
        if is_staff(user):
            requests = get_db().execute(
                """SELECT r.*, u.full_name, u.email FROM study_requests r
                   JOIN users u ON u.id = r.user_id
                   ORDER BY CASE r.status WHEN 'pending' THEN 0 ELSE 1 END,
                            r.created_at DESC"""
            ).fetchall()
        else:
            requests = get_db().execute(
                "SELECT * FROM study_requests WHERE user_id = ? ORDER BY created_at DESC",
                (user["id"],),
            ).fetchall()
        return render_template("dashboard.html", requests=requests)

    @app.route("/solicitudes/nueva", methods=["GET", "POST"])
    @login_required
    @student_required
    def new_request():
        form = RequestForm()
        if form.validate_on_submit():
            user = get_current_user()
            db = get_db()
            db.execute(
                """INSERT INTO study_requests
                   (user_id, student_code, program, academic_period, purpose)
                   VALUES (?, ?, ?, ?, ?)""",
                (
                    user["id"],
                    form.student_code.data.strip(),
                    form.program.data.strip(),
                    form.academic_period.data.strip(),
                    form.purpose.data.strip(),
                ),
            )
            db.commit()
            try:
                send_notification_email(
                    user["email"],
                    "Solicitud recibida - Constancias SENATI",
                    "Hola {},\n\nRecibimos tu solicitud de constancia de estudios. "
                    "Puedes consultar su estado en tu cuenta.".format(user["full_name"]),
                )
                flash("Solicitud enviada. Te avisaremos por correo cuando avance.", "success")
            except EmailDeliveryError:
                current_app.logger.exception("No se pudo notificar la nueva solicitud")
                flash(
                    "La solicitud se guardó, pero no se pudo enviar el correo "
                    "de confirmación.",
                    "warning",
                )
            return redirect(url_for("dashboard"))
        return render_template("request_form.html", form=form)

    @app.get("/solicitudes/<int:request_id>")
    @login_required
    def request_detail(request_id):
        record = get_request_or_404(request_id)
        form = ReviewForm()
        return render_template("request_detail.html", record=record, form=form)

    @app.post("/solicitudes/<int:request_id>/revision")
    @login_required
    @admin_required
    def review_request(request_id):
        record = get_request_or_404(request_id)
        form = ReviewForm()
        decision = request.form.get("decision", "")
        if not form.validate_on_submit() or decision not in ("approved", "rejected"):
            abort(400)
        if record["status"] != "pending":
            flash("Esta solicitud ya fue atendida.", "warning")
            return redirect(url_for("request_detail", request_id=request_id))
        db = get_db()
        certificate_number = None
        if decision == "approved":
            certificate_number = "SENATI-{}-{:06d}".format(
                datetime.now().year, request_id
            )
        db.execute(
            """UPDATE study_requests
               SET status = ?, admin_note = ?, certificate_number = ?,
                   reviewed_by = ?, updated_at = CURRENT_TIMESTAMP
               WHERE id = ?""",
            (
                decision,
                form.admin_note.data.strip() if form.admin_note.data else "",
                certificate_number,
                get_current_user()["id"],
                request_id,
            ),
        )
        db.commit()
        try:
            if decision == "approved":
                subject = "Constancia aprobada - SENATI"
                message = (
                    "Hola {},\n\nTu solicitud fue aprobada. Descarga la constancia "
                    "desde tu cuenta. Número: {}."
                ).format(record["full_name"], certificate_number)
            else:
                subject = "Actualización de solicitud - SENATI"
                message = "Hola {},\n\nTu solicitud fue rechazada. Observación: {}".format(
                    record["full_name"], form.admin_note.data or "Sin observaciones."
                )
            send_notification_email(record["email"], subject, message)
            flash(
                "Constancia aprobada y lista para descargar."
                if decision == "approved"
                else "Solicitud rechazada.",
                "success",
            )
        except EmailDeliveryError:
            current_app.logger.exception("No se pudo notificar la decisión")
            flash(
                "La decisión se guardó, pero no se pudo notificar al estudiante por correo.",
                "warning",
            )
        return redirect(url_for("request_detail", request_id=request_id))

    @app.get("/solicitudes/<int:request_id>/constancia.pdf")
    @login_required
    def download_certificate(request_id):
        record = get_request_or_404(request_id)
        user = get_current_user()
        if not is_staff(user) and record["user_id"] != user["id"]:
            abort(403)
        if record["status"] != "approved":
            abort(404)
        pdf = build_certificate_pdf(record)
        return send_file(
            pdf,
            mimetype="application/pdf",
            as_attachment=True,
            download_name="constancia-{}.pdf".format(record["certificate_number"]),
        )

    @app.cli.command("create-admin")
    @click.option("--email", prompt=True)
    @click.option("--name", prompt="Nombre", default="Administrador SENATI")
    @click.password_option()
    def create_admin(email, name, password):
        """Create or promote an administrator account."""
        normalized_email = email.strip().lower()
        if len(password) < 8:
            raise click.ClickException("La contraseña debe tener al menos 8 caracteres.")
        db = get_db()
        user = db.execute(
            "SELECT id FROM users WHERE email = ?", (normalized_email,)
        ).fetchone()
        if user:
            db.execute(
                "UPDATE users SET role = 'admin', verified = 1 WHERE id = ?",
                (user["id"],),
            )
        else:
            db.execute(
                """INSERT INTO users (full_name, email, password_hash, verified, role)
                   VALUES (?, ?, ?, 1, 'admin')""",
                (name.strip(), normalized_email, generate_password_hash(password)),
            )
        db.commit()
        click.echo("Cuenta administrativa lista.")

    return app


def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def init_db():
    db = get_db()
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            verified INTEGER NOT NULL DEFAULT 0,
            role TEXT NOT NULL DEFAULT 'student'
                CHECK (role IN ('student', 'admin', 'professor')),
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS study_requests (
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
            viewed_at TEXT,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS email_tokens (
            token_hash TEXT PRIMARY KEY,
            email TEXT NOT NULL,
            purpose TEXT NOT NULL CHECK (purpose IN ('verify', 'reset')),
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            UNIQUE (email, purpose)
        );
        """
    )
    db.commit()


def get_current_user():
    from flask import session

    user_id = session.get("user_id")
    if user_id is None:
        return None
    return get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def is_staff(user):
    return user["role"] in ("admin", "professor")


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not get_current_user():
            flash("Ingresa para continuar.", "info")
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


def student_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if get_current_user()["role"] != "student":
            abort(403)
        return view(*args, **kwargs)

    return wrapped


def admin_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not is_staff(get_current_user()):
            abort(403)
        return view(*args, **kwargs)

    return wrapped


def get_request_or_404(request_id):
    record = get_db().execute(
        """SELECT r.*, u.full_name, u.email
           FROM study_requests r JOIN users u ON u.id = r.user_id
           WHERE r.id = ?""",
        (request_id,),
    ).fetchone()
    if not record:
        abort(404)
    user = get_current_user()
    if not is_staff(user) and record["user_id"] != user["id"]:
        abort(403)
    return record


def make_token(email, purpose):
    serializer = URLSafeTimedSerializer(current_app.config["SECRET_KEY"])
    return serializer.dumps(email, salt="senati-{}".format(purpose))


def read_token(token, purpose, max_age):
    serializer = URLSafeTimedSerializer(current_app.config["SECRET_KEY"])
    try:
        email = serializer.loads(
            token, salt="senati-{}".format(purpose), max_age=max_age
        )
    except (BadSignature, SignatureExpired):
        return None
    if not isinstance(email, str):
        return None
    token_row = get_db().execute(
        "SELECT email FROM email_tokens WHERE token_hash = ? AND purpose = ?",
        (hashlib.sha256(token.encode()).hexdigest(), purpose),
    ).fetchone()
    return email if token_row and token_row["email"] == email else None


def send_account_email(user, purpose):
    smtp_host = current_app.config["SMTP_HOST"]
    mail_from = current_app.config["MAIL_FROM"]
    if not smtp_host or not mail_from:
        raise EmailDeliveryError("SMTP_HOST y MAIL_FROM son obligatorios.")
    if not current_app.config["PUBLIC_BASE_URL"]:
        raise EmailDeliveryError("PUBLIC_BASE_URL es obligatorio para enviar enlaces.")
    if purpose == "verify":
        token = make_token(user["email"], "verify")
        action_url = current_app.config["PUBLIC_BASE_URL"] + url_for(
            "verify_email", token=token
        )
        subject = "Verifica tu correo - Constancias SENATI"
        message = (
            "Hola {},\n\nVerifica tu correo para activar tu cuenta:\n{}\n\n"
            "El enlace vence en 24 horas.".format(user["full_name"], action_url)
        )
    else:
        token = make_token(user["email"], "reset")
        action_url = current_app.config["PUBLIC_BASE_URL"] + url_for(
            "reset_password", token=token
        )
        subject = "Recuperación de contraseña - Constancias SENATI"
        message = (
            "Hola {},\n\nSolicitaste cambiar tu contraseña. Usa este enlace:\n{}\n\n"
            "El enlace vence en una hora. Si no solicitaste el cambio, ignora este "
            "mensaje.".format(user["full_name"], action_url)
        )
    db = get_db()
    db.execute(
        "DELETE FROM email_tokens WHERE email = ? AND purpose = ?",
        (user["email"], purpose),
    )
    db.execute(
        "INSERT INTO email_tokens (token_hash, email, purpose) VALUES (?, ?, ?)",
        (hashlib.sha256(token.encode()).hexdigest(), user["email"], purpose),
    )
    db.commit()
    email_message = EmailMessage()
    email_message["Subject"] = subject
    email_message["From"] = mail_from
    email_message["To"] = user["email"]
    email_message.set_content(message)
    deliver_email(email_message)


def send_notification_email(recipient, subject, body):
    email_message = EmailMessage()
    email_message["Subject"] = subject
    email_message["From"] = current_app.config["MAIL_FROM"]
    email_message["To"] = recipient
    email_message.set_content(body)
    deliver_email(email_message)


def deliver_email(email_message):
    smtp_host = current_app.config["SMTP_HOST"]
    mail_from = current_app.config["MAIL_FROM"]
    if not smtp_host or not mail_from:
        raise EmailDeliveryError("SMTP_HOST y MAIL_FROM son obligatorios.")
    try:
        with smtplib.SMTP(
            smtp_host, current_app.config["SMTP_PORT"], timeout=15
        ) as server:
            if current_app.config["SMTP_USE_TLS"]:
                server.starttls()
            username = current_app.config["SMTP_USERNAME"]
            if username:
                server.login(username, current_app.config["SMTP_PASSWORD"])
            server.send_message(email_message)
    except (OSError, smtplib.SMTPException) as exc:
        raise EmailDeliveryError("No se pudo entregar el correo.") from exc


def build_certificate_pdf(record):
    output = BytesIO()
    document = canvas.Canvas(output, pagesize=A4)
    width, height = A4
    document.setTitle("Constancia de estudios {}".format(record["certificate_number"]))
    document.setFont("Helvetica-Bold", 18)
    document.drawCentredString(width / 2, height - 90, "SENATI")
    document.setFont("Helvetica-Bold", 16)
    document.drawCentredString(width / 2, height - 135, "CONSTANCIA DE ESTUDIOS")
    document.setFont("Helvetica", 12)
    paragraphs = [
        "Se deja constancia que:",
        record["full_name"],
        "Código de estudiante: {}".format(record["student_code"]),
        "Carrera o programa: {}".format(record["program"]),
        "Periodo académico: {}".format(record["academic_period"]),
        "Motivo: {}".format(record["purpose"]),
    ]
    y = height - 205
    for index, text in enumerate(paragraphs):
        document.setFont("Helvetica-Bold" if index == 1 else "Helvetica", 12)
        for line in textwrap.wrap(text, width=82) or [""]:
            document.drawString(72, y, line)
            y -= 18
        y -= 12
    document.setFont("Helvetica-Bold", 11)
    document.drawString(72, y - 25, "Número de constancia: {}".format(record["certificate_number"]))
    document.setFont("Helvetica", 9)
    document.drawString(72, 65, "Documento emitido por el sistema de constancias de estudios.")
    document.drawString(72, 50, "Verifique su autenticidad con el número de constancia indicado.")
    document.save()
    output.seek(0)
    return output


app = create_app()
