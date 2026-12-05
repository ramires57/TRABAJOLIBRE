import hashlib
import html
import logging
import os
import smtplib
import textwrap
from datetime import datetime
from email.message import EmailMessage
from email_validator import EmailNotValidError, validate_email
from io import BytesIO
from pathlib import Path
from urllib.parse import quote

import streamlit as st
from dotenv import load_dotenv
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from sqlalchemy import case, delete, func, insert, select, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from streamlit.errors import StreamlitSecretNotFoundError
from werkzeug.security import check_password_hash, generate_password_hash

from streamlit_store import (
    create_database_engine,
    email_tokens,
    study_requests,
    users,
)


LOGGER = logging.getLogger(__name__)
PROJECT_ROOT = Path(__file__).resolve().parent
load_dotenv(PROJECT_ROOT / ".env")


class EmailDeliveryError(Exception):
    pass


def setting(name, default=None):
    try:
        value = st.secrets.get(name)
    except StreamlitSecretNotFoundError:
        value = None
    if value is None or value == "":
        return os.environ.get(name, default)
    return value


@st.cache_resource
def get_engine(database_url):
    return create_database_engine(database_url)


def normalized_email(value):
    return validate_email(value.strip(), check_deliverability=False).normalized.lower()


def token_serializer():
    secret_key = setting("SECRET_KEY")
    if not secret_key or secret_key == "replace-with-a-long-random-secret":
        raise EmailDeliveryError("Configura una SECRET_KEY segura.")
    return URLSafeTimedSerializer(secret_key)


def create_action_token(engine, email, purpose):
    serializer = token_serializer()
    token = serializer.dumps(email, salt="senati-{}".format(purpose))
    digest = hashlib.sha256(token.encode()).hexdigest()
    with engine.begin() as connection:
        connection.execute(
            delete(email_tokens).where(
                email_tokens.c.email == email,
                email_tokens.c.purpose == purpose,
            )
        )
        connection.execute(
            insert(email_tokens).values(
                token_hash=digest,
                email=email,
                purpose=purpose,
            )
        )
    return token


def decode_action_token(token, purpose, max_age):
    try:
        email = token_serializer().loads(
            token,
            salt="senati-{}".format(purpose),
            max_age=max_age,
        )
    except (BadSignature, SignatureExpired, EmailDeliveryError):
        return None
    return email if isinstance(email, str) else None


def token_is_active(engine, token, email, purpose):
    digest = hashlib.sha256(token.encode()).hexdigest()
    with engine.connect() as connection:
        return (
            connection.execute(
                select(email_tokens.c.token_hash).where(
                    email_tokens.c.token_hash == digest,
                    email_tokens.c.email == email,
                    email_tokens.c.purpose == purpose,
                )
            ).first()
            is not None
        )


def send_email(recipient, subject, body):
    smtp_host = setting("SMTP_HOST", "")
    mail_from = setting("MAIL_FROM", "")
    if not smtp_host or not mail_from:
        raise EmailDeliveryError("Configura SMTP_HOST y MAIL_FROM.")
    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = mail_from
    message["To"] = recipient
    message.set_content(body)
    try:
        smtp_port = int(setting("SMTP_PORT", 587))
    except (TypeError, ValueError) as error:
        raise EmailDeliveryError("SMTP_PORT debe ser un número válido.") from error
    if not 1 <= smtp_port <= 65535:
        raise EmailDeliveryError("SMTP_PORT debe estar entre 1 y 65535.")
    try:
        with smtplib.SMTP(
            smtp_host,
            smtp_port,
            timeout=15,
        ) as server:
            if str(setting("SMTP_USE_TLS", "true")).lower() == "true":
                server.starttls()
            username = setting("SMTP_USERNAME", "")
            if username:
                server.login(username, setting("SMTP_PASSWORD", ""))
            server.send_message(message)
    except (OSError, smtplib.SMTPException) as error:
        raise EmailDeliveryError("No se pudo entregar el correo.") from error


def send_action_email(engine, user, purpose):
    base_url = str(setting("PUBLIC_BASE_URL", "")).rstrip("/")
    if not base_url:
        raise EmailDeliveryError("Configura PUBLIC_BASE_URL con la URL de esta aplicación.")
    token = create_action_token(engine, user["email"], purpose)
    if purpose == "verify":
        subject = "Verifica tu correo - Constancias SENATI"
        path = "/?verify="
        message = (
            "Hola {},\n\nVerifica tu correo para activar tu cuenta:\n{}\n\n"
            "El enlace vence en 24 horas."
        )
    else:
        subject = "Recuperación de contraseña - Constancias SENATI"
        path = "/?reset="
        message = (
            "Hola {},\n\nSolicitaste cambiar tu contraseña. Usa este enlace:\n{}\n\n"
            "El enlace vence en una hora. Si no solicitaste el cambio, ignora este "
            "mensaje."
        )
    action_url = "{}{}{}".format(base_url, path, quote(token, safe=""))
    send_email(
        user["email"],
        subject,
        message.format(user["full_name"], action_url),
    )


def verify_action_token(engine, token):
    email = decode_action_token(token, "verify", 24 * 60 * 60)
    if not email:
        return False
    digest = hashlib.sha256(token.encode()).hexdigest()
    with engine.begin() as connection:
        active = connection.execute(
            select(email_tokens.c.token_hash).where(
                email_tokens.c.token_hash == digest,
                email_tokens.c.email == email,
                email_tokens.c.purpose == "verify",
            )
        ).first()
        if not active:
            return False
        connection.execute(
            delete(email_tokens).where(email_tokens.c.token_hash == digest)
        )
        updated_user = connection.execute(
            update(users).where(users.c.email == email).values(verified=True)
        )
        if updated_user.rowcount != 1:
            return False
    return True


def reset_password_with_token(engine, token, password):
    email = decode_action_token(token, "reset", 60 * 60)
    if not email:
        return False
    digest = hashlib.sha256(token.encode()).hexdigest()
    with engine.begin() as connection:
        active = connection.execute(
            select(email_tokens.c.token_hash).where(
                email_tokens.c.token_hash == digest,
                email_tokens.c.email == email,
                email_tokens.c.purpose == "reset",
            )
        ).first()
        if not active:
            return False
        connection.execute(
            delete(email_tokens).where(email_tokens.c.token_hash == digest)
        )
        connection.execute(
            update(users)
            .where(users.c.email == email)
            .values(password_hash=generate_password_hash(password))
        )
    return True


def bootstrap_professor(engine):
    email = setting("PROFESSOR_EMAIL", "") or setting("ADMIN_EMAIL", "")
    password = setting("PROFESSOR_PASSWORD", "") or setting("ADMIN_PASSWORD", "")
    if not email or not password:
        with engine.connect() as connection:
            return (
                connection.execute(
                    select(users.c.id)
                    .where(users.c.role.in_(("admin", "professor")))
                    .limit(1)
                ).first()
                is not None
            )
    normalized = normalized_email(email)
    with engine.begin() as connection:
        account = connection.execute(
            select(users.c.id, users.c.role).where(users.c.email == normalized)
        ).first()
        if account is None:
            connection.execute(
                insert(users).values(
                    full_name=(
                        setting("PROFESSOR_NAME", "")
                        or setting("ADMIN_NAME", "Profesor SENATI")
                    ),
                    email=normalized,
                    password_hash=generate_password_hash(password),
                    verified=True,
                    role="professor",
                )
            )
        elif account.role not in ("admin", "professor"):
            connection.execute(
                update(users)
                .where(users.c.id == account.id)
                .values(
                    password_hash=generate_password_hash(password),
                    verified=True,
                    role="professor",
                )
            )
    return True


def fetch_user(engine, user_id):
    with engine.connect() as connection:
        return connection.execute(
            select(users).where(users.c.id == user_id)
        ).mappings().first()


def set_notice(level, message):
    st.session_state["notice"] = (level, message)


def show_notice():
    notice = st.session_state.pop("notice", None)
    if notice:
        level, message = notice
        getattr(st, level)(message)


def render_verify_query(engine):
    token = st.query_params.get("verify")
    if not token:
        return
    if verify_action_token(engine, token):
        set_notice("success", "Correo verificado. Ya puedes ingresar.")
    else:
        set_notice("error", "El enlace no es válido, venció o ya fue utilizado.")
    del st.query_params["verify"]


def render_reset_query(engine):
    token = st.query_params.get("reset")
    if not token:
        return False
    email = decode_action_token(token, "reset", 60 * 60)
    if not email or not token_is_active(engine, token, email, "reset"):
        st.error("El enlace de recuperación no es válido o venció.")
        if st.button("Volver al inicio de sesión"):
            del st.query_params["reset"]
            st.rerun()
        return True

    st.title("Crear una nueva contraseña")
    st.caption("El enlace es de un solo uso y vence en una hora.")
    with st.form("reset_password_form"):
        password = st.text_input("Nueva contraseña", type="password", max_chars=128)
        confirmation = st.text_input("Confirmar contraseña", type="password", max_chars=128)
        submitted = st.form_submit_button("Actualizar contraseña")
    if submitted:
        if len(password) < 8:
            st.error("La contraseña debe tener al menos 8 caracteres.")
        elif password != confirmation:
            st.error("Las contraseñas no coinciden.")
        elif reset_password_with_token(engine, token, password):
            del st.query_params["reset"]
            set_notice("success", "Contraseña actualizada. Ya puedes ingresar.")
            st.rerun()
        else:
            st.error("El enlace ya no es válido. Solicita uno nuevo.")
    return True


def render_registration(engine):
    with st.form("register_form", clear_on_submit=False):
        name = st.text_input("Nombres y apellidos", max_chars=120)
        email = st.text_input("Correo electrónico", max_chars=320)
        password = st.text_input("Contraseña", type="password", max_chars=128)
        submitted = st.form_submit_button("Crear cuenta", use_container_width=True)
    if not submitted:
        return
    if not name.strip() or len(password) < 8:
        st.error("Completa tu nombre y usa una contraseña de al menos 8 caracteres.")
        return
    try:
        email = normalized_email(email)
    except EmailNotValidError as error:
        st.error("Ingresa un correo válido: {}".format(error))
        return

    with engine.connect() as connection:
        existing = connection.execute(
            select(users).where(users.c.email == email)
        ).mappings().first()
    if existing:
        if not existing["verified"]:
            st.session_state["auth_view"] = "resend"
            set_notice(
                "warning",
                "La cuenta ya existe y falta verificarla. Solicita otro enlace.",
            )
            st.rerun()
        else:
            st.error("Ese correo ya tiene una cuenta.")
        return
    try:
        with engine.begin() as connection:
            result = connection.execute(
                insert(users).values(
                    full_name=name.strip(),
                    email=email,
                    password_hash=generate_password_hash(password),
                    verified=False,
                    role="student",
                )
            )
            user_id = result.inserted_primary_key[0]
            user = connection.execute(
                select(users).where(users.c.id == user_id)
            ).mappings().one()
    except IntegrityError:
        st.error("No se pudo crear la cuenta. Comprueba si el correo ya está registrado.")
        return

    try:
        send_action_email(engine, user, "verify")
        st.session_state["auth_view"] = "login"
        set_notice("success", "Cuenta creada. Revisa tu correo para verificarla.")
        st.rerun()
    except EmailDeliveryError as error:
        LOGGER.exception("No se pudo enviar la verificación")
        st.session_state["auth_view"] = "resend"
        set_notice(
            "error",
            "La cuenta se creó, pero no se pudo enviar el correo. {} "
            "Configura SMTP y solicita el enlace nuevamente.".format(error),
        )
        st.rerun()


def render_login(engine):
    with st.form("login_form"):
        email = st.text_input("Correo electrónico", key="login_email")
        password = st.text_input(
            "Contraseña", type="password", max_chars=128, key="login_password"
        )
        recover = st.form_submit_button(
            "¿Olvidaste tu contraseña?",
            key="open_recovery",
            use_container_width=True,
        )
        submitted = st.form_submit_button("Ingresar", use_container_width=True)
    if recover:
        st.session_state["auth_view"] = "recovery"
        st.rerun()
        return
    if not submitted:
        return
    try:
        email = normalized_email(email)
    except EmailNotValidError:
        st.error("Correo o contraseña incorrectos.")
        return
    with engine.connect() as connection:
        user = connection.execute(
            select(users).where(users.c.email == email)
        ).mappings().first()
    if not user or not check_password_hash(user["password_hash"], password):
        st.error("Correo o contraseña incorrectos.")
    elif not user["verified"]:
        st.session_state["auth_view"] = "resend"
        set_notice("warning", "Verifica tu correo antes de ingresar.")
        st.rerun()
    else:
        st.session_state["user_id"] = user["id"]
        st.rerun()


def render_resend_verification(engine):
    with st.form("resend_verification_form"):
        email = st.text_input("Correo de tu cuenta", max_chars=320)
        submitted = st.form_submit_button("Enviar enlace", use_container_width=True)
    if not submitted:
        return
    try:
        email = normalized_email(email)
    except EmailNotValidError:
        st.info("Si hay una cuenta pendiente con ese correo, recibirás un enlace.")
        return
    with engine.connect() as connection:
        user = connection.execute(
            select(users).where(users.c.email == email)
        ).mappings().first()
    if user and not user["verified"]:
        try:
            send_action_email(engine, user, "verify")
        except EmailDeliveryError as error:
            LOGGER.exception("No se pudo reenviar la verificación")
            st.error("No se pudo enviar el correo. {}".format(error))
            return
    st.info("Si la cuenta está pendiente, enviaremos un nuevo enlace.")


def render_password_recovery(engine):
    with st.form("forgot_password_form"):
        email = st.text_input("Correo de tu cuenta", max_chars=320)
        submitted = st.form_submit_button("Enviar instrucciones", use_container_width=True)
    if not submitted:
        return
    try:
        email = normalized_email(email)
    except EmailNotValidError:
        st.info("Si existe una cuenta verificada, recibirás instrucciones.")
        return
    with engine.connect() as connection:
        user = connection.execute(
            select(users).where(users.c.email == email, users.c.verified.is_(True))
        ).mappings().first()
    if user:
        try:
            send_action_email(engine, user, "reset")
        except EmailDeliveryError as error:
            LOGGER.exception("No se pudo enviar la recuperación")
            st.error("No se pudo enviar el correo. {}".format(error))
            return
    st.info("Si existe una cuenta verificada, recibirás instrucciones.")


def render_guest_page(engine):
    info_column, auth_column = st.columns([1.1, 0.9], gap="large")
    with info_column:
        st.markdown('<div class="auth-kicker">SENATI · SERVICIOS ACADÉMICOS</div>', unsafe_allow_html=True)
        st.markdown(
            '<div class="auth-hero">Constancias<br><span>sin vueltas.</span></div>',
            unsafe_allow_html=True,
        )
        st.markdown(
            '<div class="auth-description">Solicita, sigue y descarga tus constancias '
            'de estudios desde un solo lugar.</div>',
            unsafe_allow_html=True,
        )
        st.markdown(
            '<div class="auth-feature"><span>01</span> Verificación segura por correo</div>'
            '<div class="auth-feature"><span>02</span> Seguimiento de tu solicitud</div>'
            '<div class="auth-feature"><span>03</span> Constancia PDF y lectura accesible</div>',
            unsafe_allow_html=True,
        )

    with auth_column:
        with st.container(border=True):
            view = st.session_state.get("auth_view", "login")
            if view == "register":
                st.markdown("### Crear cuenta")
                st.caption("Registra tu correo para empezar.")
                render_registration(engine)
                st.markdown('<div class="auth-switch-label">¿Ya tienes cuenta?</div>', unsafe_allow_html=True)
                if st.button("Volver a ingresar", key="show_login", use_container_width=True):
                    st.session_state["auth_view"] = "login"
                    st.rerun()
            elif view == "recovery":
                st.markdown("### Recuperar contraseña")
                st.caption("Te enviaremos un enlace a tu correo.")
                render_password_recovery(engine)
                if st.button("Volver a ingresar", key="recovery_back", use_container_width=True):
                    st.session_state["auth_view"] = "login"
                    st.rerun()
            elif view == "resend":
                st.markdown("### Verifica tu correo")
                st.caption("Solicita un nuevo enlace de verificación.")
                render_resend_verification(engine)
                if st.button("Volver a ingresar", key="resend_back", use_container_width=True):
                    st.session_state["auth_view"] = "login"
                    st.rerun()
            else:
                st.markdown("### Iniciar sesión")
                st.caption("Ingresa con el correo y la contraseña de tu cuenta.")
                render_login(engine)
                st.markdown('<div class="auth-switch-label">¿Eres nuevo?</div>', unsafe_allow_html=True)
                if st.button("Crear una cuenta", key="show_register", use_container_width=True):
                    st.session_state["auth_view"] = "register"
                    st.rerun()


def build_certificate_pdf(record):
    output = BytesIO()
    document = canvas.Canvas(output, pagesize=A4)
    width, height = A4
    document.setTitle("Constancia de estudios {}".format(record["certificate_number"]))
    document.setFont("Helvetica-Bold", 18)
    document.drawCentredString(width / 2, height - 90, "SENATI")
    document.setFont("Helvetica-Bold", 16)
    document.drawCentredString(width / 2, height - 135, "CONSTANCIA DE ESTUDIOS")
    y = height - 200
    paragraphs = (
        ("Se deja constancia que:", False),
        (record["full_name"], True),
        ("Código de estudiante: {}".format(record["student_code"]), False),
        ("Carrera o programa: {}".format(record["program"]), False),
        ("Periodo académico: {}".format(record["academic_period"]), False),
        ("Motivo: {}".format(record["purpose"]), False),
    )
    for text, bold in paragraphs:
        document.setFont("Helvetica-Bold" if bold else "Helvetica", 12)
        for line in textwrap.wrap(str(text), width=82) or [""]:
            document.drawString(72, y, line)
            y -= 18
        y -= 12
    document.setFont("Helvetica-Bold", 11)
    document.drawString(
        72,
        y - 10,
        "Número de constancia: {}".format(record["certificate_number"]),
    )
    document.setFont("Helvetica", 9)
    document.drawString(72, 65, "Documento emitido por el sistema de constancias de estudios.")
    document.drawString(72, 50, "Verifique su autenticidad con el número de constancia indicado.")
    document.save()
    output.seek(0)
    return output.getvalue()


def render_audio(text):
    escaped_text = html.escape(text, quote=True)
    component_html = """
    <div data-speech-text="{text}" style="display:flex;gap:8px;align-items:center;font-family:sans-serif">
      <button type="button" class="play">▶ Escuchar constancia</button>
      <button type="button" class="stop">■ Detener</button>
      <span class="status" aria-live="polite"></span>
    </div>
    <script>
      const root = document.currentScript.previousElementSibling;
      const text = root.dataset.speechText;
      root.querySelector(".play").addEventListener("click", () => {{
        if (!("speechSynthesis" in window)) {{
          root.querySelector(".status").textContent = "La lectura en voz no está disponible en este navegador.";
          return;
        }}
        window.speechSynthesis.cancel();
        const utterance = new SpeechSynthesisUtterance(text);
        utterance.lang = "es-PE";
        window.speechSynthesis.speak(utterance);
      }});
      root.querySelector(".stop").addEventListener("click", () => window.speechSynthesis.cancel());
    </script>
    """.format(text=escaped_text)
    st.components.v1.html(component_html, height=48)


def request_status_label(status):
    return {
        "pending": "En revisión",
        "approved": "Aprobada",
        "rejected": "Rechazada",
    }.get(status, status)


def student_request_status(record):
    if record["status"] == "pending":
        return "Leída · En revisión" if record["viewed_at"] else "Pendiente · Sin leer"
    return request_status_label(record["status"])


def professor_read_status(record):
    return "Leída" if record["viewed_at"] else "Sin leer"


def mark_request_viewed(engine, request_id):
    with engine.begin() as connection:
        connection.execute(
            update(study_requests)
            .where(
                study_requests.c.id == request_id,
                study_requests.c.status == "pending",
                study_requests.c.viewed_at.is_(None),
            )
            .values(viewed_at=func.current_timestamp())
        )


def send_request_notification(user):
    send_email(
        user["email"],
        "Solicitud recibida - Constancias SENATI",
        "Hola {},\n\nRecibimos tu solicitud de constancia. "
        "Puedes consultar su estado en tu cuenta.".format(user["full_name"]),
    )


def render_student_requests(engine, user):
    with engine.connect() as connection:
        records = connection.execute(
            select(study_requests)
            .where(study_requests.c.user_id == user["id"])
            .order_by(study_requests.c.created_at.desc())
        ).mappings().all()
    st.subheader("Mis solicitudes")
    if not records:
        st.info("Aún no tienes solicitudes. Usa «Nueva solicitud» para iniciar un trámite.")
        return
    for record in records:
        title = "{} · {} · {}".format(
            student_request_status(record),
            record["program"],
            record["academic_period"],
        )
        with st.expander(title):
            st.write("**Código de estudiante:** {}".format(record["student_code"]))
            st.write("**Motivo:** {}".format(record["purpose"]))
            st.write("**Estado:** {}".format(student_request_status(record)))
            if record["status"] == "pending":
                st.info(
                    "El profesor ya leyó tu solicitud."
                    if record["viewed_at"]
                    else "El profesor aún no ha leído tu solicitud."
                )
            if record["admin_note"]:
                st.write("**Observación:** {}".format(record["admin_note"]))
            if record["status"] == "approved":
                pdf = build_certificate_pdf(
                    {
                        **record,
                        "full_name": user["full_name"],
                    }
                )
                st.download_button(
                    "Descargar constancia PDF",
                    data=pdf,
                    file_name="constancia-{}.pdf".format(record["certificate_number"]),
                    mime="application/pdf",
                    key="download_{}".format(record["id"]),
                )
                render_audio(
                    "{}. Constancia de estudios. Código de estudiante {}. Carrera {}. "
                    "Periodo académico {}. Número de constancia {}.".format(
                        user["full_name"],
                        record["student_code"],
                        record["program"],
                        record["academic_period"],
                        record["certificate_number"],
                    )
                )


def render_new_request(engine, user):
    st.subheader("Nueva solicitud")
    with st.form("new_request_form"):
        student_code = st.text_input("Código de estudiante", max_chars=40)
        program = st.text_input("Carrera o programa", max_chars=120)
        academic_period = st.text_input("Periodo académico", max_chars=80)
        purpose = st.text_area("Motivo de la solicitud", max_chars=500)
        submitted = st.form_submit_button("Enviar solicitud", use_container_width=True)
    if not submitted:
        return
    values = (student_code.strip(), program.strip(), academic_period.strip(), purpose.strip())
    if not all(values):
        st.error("Completa todos los campos antes de enviar.")
        return
    try:
        with engine.begin() as connection:
            connection.execute(
                insert(study_requests).values(
                    user_id=user["id"],
                    student_code=values[0],
                    program=values[1],
                    academic_period=values[2],
                    purpose=values[3],
                )
            )
    except IntegrityError:
        st.error("No se pudo guardar la solicitud. Inténtalo nuevamente.")
        return
    try:
        send_request_notification(user)
        st.success("Solicitud enviada. Te avisaremos por correo cuando avance.")
    except EmailDeliveryError as error:
        LOGGER.exception("No se pudo notificar la nueva solicitud")
        st.warning("La solicitud se guardó, pero no se envió el correo. {}".format(error))


def fetch_staff_requests(engine):
    with engine.connect() as connection:
        return connection.execute(
            select(
                study_requests,
                users.c.full_name,
                users.c.email,
            )
            .join(users, users.c.id == study_requests.c.user_id)
            .order_by(
                case((study_requests.c.status == "pending", 0), else_=1),
                study_requests.c.created_at.desc(),
            )
        ).mappings().all()


def render_staff_requests(engine, professor):
    st.subheader("Solicitudes de estudiantes")
    records = fetch_staff_requests(engine)
    if not records:
        st.info("Aún no hay solicitudes.")
        return
    st.dataframe(
        [
            {
                "Solicitud": "#{:06d}".format(record["id"]),
                "Estudiante": record["full_name"],
                "Carrera": record["program"],
                "Periodo": record["academic_period"],
                "Estado": student_request_status(record),
            }
            for record in records
        ],
        hide_index=True,
        width="stretch",
    )
    records_by_id = {record["id"]: record for record in records}
    selected_id = st.selectbox(
        "Abrir una solicitud",
        options=[None] + list(records_by_id),
        format_func=lambda request_id: (
            "Selecciona una solicitud"
            if request_id is None
            else "#{:06d} · {} · {}".format(
                request_id,
                records_by_id[request_id]["full_name"],
                records_by_id[request_id]["program"],
            )
        ),
        key="professor_selected_request",
    )
    if selected_id is None:
        return

    record = records_by_id[selected_id]
    if record["status"] == "pending" and not record["viewed_at"]:
        mark_request_viewed(engine, selected_id)
        st.rerun()

    st.markdown("#### Solicitud #{:06d}".format(record["id"]))
    st.write("**Estudiante:** {}".format(record["full_name"]))
    st.write("**Correo:** {}".format(record["email"]))
    st.write("**Código de estudiante:** {}".format(record["student_code"]))
    st.write("**Carrera:** {}".format(record["program"]))
    st.write("**Periodo académico:** {}".format(record["academic_period"]))
    st.write("**Motivo:** {}".format(record["purpose"]))
    st.write("**Estado:** {}".format(student_request_status(record)))
    st.caption("Lectura del profesor: {}".format(professor_read_status(record)))
    if record["admin_note"]:
        st.write("**Observación:** {}".format(record["admin_note"]))

    if record["status"] == "pending":
        with st.form("review_{}".format(record["id"])):
            note = st.text_area("Observación", max_chars=500)
            approve = st.form_submit_button("Aprobar y emitir")
            reject = st.form_submit_button("Rechazar")
        if approve or reject:
            decision = "approved" if approve else "rejected"
            certificate_number = (
                "SENATI-{}-{:06d}".format(datetime.now().year, record["id"])
                if approve
                else None
            )
            with engine.begin() as connection:
                result = connection.execute(
                    update(study_requests)
                    .where(
                        study_requests.c.id == record["id"],
                        study_requests.c.status == "pending",
                    )
                    .values(
                        status=decision,
                        admin_note=note.strip(),
                        certificate_number=certificate_number,
                        reviewed_by=professor["id"],
                        viewed_at=func.coalesce(
                            study_requests.c.viewed_at,
                            func.current_timestamp(),
                        ),
                        updated_at=func.current_timestamp(),
                    )
                )
            if result.rowcount != 1:
                set_notice("warning", "Otro profesor ya atendió esta solicitud.")
                st.rerun()
            subject = (
                "Constancia aprobada - SENATI"
                if approve
                else "Actualización de solicitud - SENATI"
            )
            body = (
                "Hola {},\n\nTu solicitud fue aprobada. Número: {}."
                if approve
                else "Hola {},\n\nTu solicitud fue rechazada. Observación: {}"
            ).format(
                record["full_name"],
                certificate_number if approve else (note.strip() or "Sin observaciones."),
            )
            try:
                send_email(record["email"], subject, body)
                set_notice("success", "Decisión guardada y estudiante notificado.")
            except EmailDeliveryError as error:
                LOGGER.exception("No se pudo notificar la decisión")
                set_notice(
                    "warning",
                    "La decisión se guardó, pero no se envió el correo. {}".format(error),
                )
            st.rerun()
    elif record["status"] == "approved":
        st.write("**Número de constancia:** {}".format(record["certificate_number"]))
        pdf = build_certificate_pdf(record)
        st.download_button(
            "Descargar PDF",
            data=pdf,
            file_name="constancia-{}.pdf".format(record["certificate_number"]),
            mime="application/pdf",
            key="admin_download_{}".format(record["id"]),
        )


def render_signed_in_page(engine, user):
    st.sidebar.title("SENATI")
    st.sidebar.caption("Constancias de estudios")
    st.sidebar.write("Hola, {}".format(user["full_name"]))
    options = ["Mis solicitudes", "Nueva solicitud"]
    if user["role"] in ("admin", "professor"):
        options = ["Solicitudes recibidas"]
    page = st.sidebar.radio("Menú", options)
    if st.sidebar.button("Cerrar sesión", use_container_width=True):
        st.session_state.pop("user_id", None)
        st.rerun()
    st.title("Gestión de constancias")
    if user["role"] in ("admin", "professor"):
        render_staff_requests(engine, user)
    elif page == "Nueva solicitud":
        render_new_request(engine, user)
    else:
        render_student_requests(engine, user)


def apply_theme():
    st.markdown(
        """
        <style>
        .stApp {
            background:
                radial-gradient(circle at 12% 18%, rgba(22, 140, 255, .18), transparent 31%),
                radial-gradient(circle at 92% 78%, rgba(0, 204, 255, .08), transparent 27%),
                #070a10;
            color: #e8f2ff;
        }
        [data-testid="stHeader"] { background: rgba(7, 10, 16, .82); }
        [data-testid="stSidebar"] {
            background: #090e17;
            border-right: 1px solid rgba(53, 142, 255, .2);
        }
        .main .block-container { max-width: 1120px; padding-top: 2.4rem; }
        h1, h2, h3 { color: #f3f8ff; letter-spacing: -.025em; }
        .auth-kicker {
            margin: 3.4rem 0 1.1rem;
            color: #58b4ff;
            font-size: .75rem;
            font-weight: 800;
            letter-spacing: .16em;
        }
        .auth-hero {
            color: #f5f9ff;
            font-size: clamp(2.8rem, 6vw, 4.7rem);
            font-weight: 800;
            line-height: 1.02;
            letter-spacing: -.06em;
        }
        .auth-hero span {
            color: #278fff;
            text-shadow: 0 0 32px rgba(39, 143, 255, .32);
        }
        .auth-description {
            max-width: 30rem;
            margin: 1.4rem 0 2.2rem;
            color: #a4b4c9;
            font-size: 1.05rem;
            line-height: 1.7;
        }
        .auth-feature {
            margin: .85rem 0;
            color: #c3d0e1;
            font-size: .92rem;
        }
        .auth-feature span {
            margin-right: .8rem;
            color: #55b3ff;
            font-weight: 800;
        }
        .auth-switch-label {
            margin: 1.2rem 0 .45rem;
            color: #95a8c0;
            font-size: .85rem;
            text-align: center;
        }
        [data-testid="stVerticalBlockBorderWrapper"] {
            border: 1px solid rgba(78, 150, 255, .25);
            border-radius: 20px;
            background: rgba(13, 20, 32, .94);
            box-shadow: 0 20px 70px rgba(0, 0, 0, .35), 0 0 35px rgba(0, 119, 255, .08);
        }
        [data-testid="stTextInput"] input,
        [data-testid="stTextArea"] textarea {
            color: #eff7ff;
            border: 1px solid #26354a;
            border-radius: 10px;
            background: #080d15;
        }
        [data-testid="stTextInput"] input:focus,
        [data-testid="stTextArea"] textarea:focus {
            border-color: #168cff;
            box-shadow: 0 0 0 1px #168cff, 0 0 18px rgba(22, 140, 255, .16);
        }
        .stButton button, .stFormSubmitButton button {
            min-height: 2.75rem;
            color: #eaf5ff;
            border: 1px solid #28415f;
            border-radius: 10px;
            background: #101a28;
            transition: .18s ease;
        }
        .stButton button:hover, .stFormSubmitButton button:hover {
            color: #fff;
            border-color: #168cff;
            background: #12243a;
            box-shadow: 0 0 18px rgba(22, 140, 255, .18);
        }
        [data-testid="stAlert"] {
            color: #dceaff;
            border: 1px solid rgba(43, 139, 255, .28);
            border-left: 3px solid #168cff;
            border-radius: 10px;
            background: #0c1420;
        }
        [data-testid="stAlert"] p { color: #dceaff; }
        [data-testid="stMetric"] {
            padding: 1rem;
            border: 1px solid rgba(78, 150, 255, .2);
            border-radius: 14px;
            background: #0d1420;
        }
        [data-testid="stExpander"] {
            border: 1px solid #202f43;
            border-radius: 12px;
            background: #0c121c;
        }
        @media (max-width: 760px) {
            .auth-kicker { margin-top: 1rem; }
            .auth-description { margin-bottom: 1.3rem; }
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def main():
    st.set_page_config(
        page_title="Constancias SENATI",
        page_icon="📄",
        layout="centered",
    )
    apply_theme()
    database_url = setting("DATABASE_URL", "")
    try:
        engine = get_engine(database_url or None)
        has_professor_config = bootstrap_professor(engine)
    except EmailNotValidError:
        st.error("PROFESSOR_EMAIL debe ser una dirección de correo válida.")
        st.stop()
    except (SQLAlchemyError, OSError, ValueError):
        st.error(
            "No se pudo inicializar la base de datos. Revisa DATABASE_URL y sus credenciales."
        )
        st.stop()

    if engine.dialect.name == "sqlite":
        st.warning(
            "Estás usando SQLite local. Para Streamlit Cloud, configura DATABASE_URL "
            "con una base PostgreSQL persistente; el disco local de la nube no es permanente."
        )
    if not has_professor_config:
        st.warning(
            "Aún no hay profesor inicial. Configura PROFESSOR_EMAIL, "
            "PROFESSOR_PASSWORD y PROFESSOR_NAME en .env o en los Secrets de "
            "Streamlit Cloud."
        )

    render_verify_query(engine)
    show_notice()
    if render_reset_query(engine):
        return

    user_id = st.session_state.get("user_id")
    user = fetch_user(engine, user_id) if user_id else None
    if user is None:
        st.session_state.pop("user_id", None)
        render_guest_page(engine)
    else:
        render_signed_in_page(engine, user)


if __name__ == "__main__":
    main()
