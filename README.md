# Constancias de estudios SENATI

Aplicación para solicitudes de constancias, verificación de correo, recuperación de cuenta, revisión por profesores, descarga de PDF y lectura accesible. La entrada de despliegue es `streamlit_app.py`; el módulo Flask `app.py` se conserva como alternativa local.

## Ejecutar localmente

Requiere Python 3.10 o posterior.

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

Edita `.env` y define `SECRET_KEY`, SMTP (`SMTP_HOST`, `SMTP_PORT`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `MAIL_FROM`), `PUBLIC_BASE_URL=http://localhost:8501` y los datos iniciales del profesor (`PROFESSOR_EMAIL`, `PROFESSOR_PASSWORD`, `PROFESSOR_NAME`). Para generar una clave, ejecuta `python -c "import secrets; print(secrets.token_urlsafe(48))"`. Ejecuta la aplicación:

```powershell
streamlit run streamlit_app.py
```

Sin `DATABASE_URL`, el modo local crea `instance/senati_constancias.sqlite`. El panel mostrará una advertencia: el almacenamiento local de Streamlit Cloud no es persistente y no debe usarse para datos reales.

## Publicar en Streamlit Community Cloud

1. Sube el proyecto a un repositorio Git y crea una aplicación en Streamlit Community Cloud.
2. Selecciona `streamlit_app.py` como **Main file path**.
3. En **App settings → Secrets**, copia y completa los valores de `.streamlit/secrets.toml.example`.
4. Configura `DATABASE_URL` con una base PostgreSQL persistente (por ejemplo, un proveedor administrado compatible con PostgreSQL). La URL debe usar `postgresql+psycopg://...` o `postgresql://...`; se requiere SSL para la conexión remota.
5. Configura una `SECRET_KEY` larga, `PUBLIC_BASE_URL` con la URL pública `https://...streamlit.app`, SMTP real y las variables iniciales `PROFESSOR_EMAIL`, `PROFESSOR_PASSWORD` y `PROFESSOR_NAME`.
6. La aplicación crea las tablas y la cuenta inicial del profesor al arrancar. Después de confirmar el primer acceso, puedes retirar `PROFESSOR_PASSWORD` de Secrets.

No subas `.env` ni `.streamlit/secrets.toml` al repositorio; están excluidos por `.gitignore`. No publiques el servicio con SQLite local: en Streamlit Cloud los datos pueden desaparecer al reiniciar o volver a desplegar. Los datos de estudiantes son personales; usa credenciales privadas, una base con acceso restringido y el HTTPS de la plataforma.

## Funcionalidad

- Registro de estudiantes y enlaces de verificación por correo de un solo uso.
- Acceso y registro en una sola pantalla oscura con acentos azul eléctrico; la recuperación aparece justo debajo del campo de contraseña.
- Recuperación de contraseña por correo, con vencimiento y uso único.
- Los alumnos crean solicitudes y consultan solo las propias; profesores ven todas, las revisan y pueden aprobarlas o rechazarlas.
- El alumno ve si su solicitud sigue pendiente, si el profesor ya la leyó o si fue resuelta.
- Notificaciones SMTP de cambios.
- Descarga de constancias aprobadas en PDF y lectura en voz del navegador.
- Contraseñas con hash; tokens almacenados como hash; autorización por rol.

Si aparece «La cuenta se creó pero no se pudo enviar el correo», la cuenta ya está guardada, pero sin verificar. Configura `PUBLIC_BASE_URL` con la dirección exacta de la aplicación y las variables SMTP; después solicita otro enlace desde **Reenviar verificación**. No hace falta registrarse de nuevo.

La versión Flask puede iniciarse localmente con `flask --app app run`; para Streamlit Cloud usa `streamlit_app.py`.

## Pruebas

```powershell
python -m unittest discover -s tests -v
```
