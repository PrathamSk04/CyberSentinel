
import html
import logging
import smtplib
import ssl
import socket
from email.message import EmailMessage

from fastapi import HTTPException, status

from app.core.config import get_settings

logger = logging.getLogger("cybersentinel.email")

# Localized OTP email copy
_OTP_COPY: dict[str, dict[str, dict[str, str]]] = {
    "en": {
        "registration": {
            "subject": "CyberSentinel — Verify your Gmail address",
            "heading": "Verify your account",
            "intro": "Use this one-time verification code to complete your CyberSentinel registration:",
        },
        "google_otp": {
            "subject": "CyberSentinel — Second-step verification code",
            "heading": "Complete Google Sign-In",
            "intro": "Google verified your identity. Enter this separate CyberSentinel code to finish signing in:",
        },
        "password_reset": {
            "subject": "CyberSentinel — Password reset code",
            "heading": "Reset your password",
            "intro": "Use this one-time code to reset your CyberSentinel password:",
        },
        "common": {
            "expiry": "This code expires in 5 minutes and can only be used once.",
            "warning": "If you did not request this code, ignore this email. Never share your OTP with anyone.",
            "footer": "CyberSentinel — AI-Powered Threat Detection & Intelligence",
        },
    },
    "hi": {
        "registration": {
            "subject": "CyberSentinel — अपना Gmail पता सत्यापित करें",
            "heading": "अपना खाता सत्यापित करें",
            "intro": "अपना CyberSentinel पंजीकरण पूरा करने के लिए इस एक-बार सत्यापन कोड का उपयोग करें:",
        },
        "google_otp": {
            "subject": "CyberSentinel — दूसरा सत्यापन कोड",
            "heading": "Google साइन-इन पूरा करें",
            "intro": "Google ने आपकी पहचान सत्यापित कर ली है। साइन-इन पूरा करने के लिए यह अलग CyberSentinel कोड दर्ज करें:",
        },
        "password_reset": {
            "subject": "CyberSentinel — पासवर्ड रीसेट कोड",
            "heading": "अपना पासवर्ड रीसेट करें",
            "intro": "अपना CyberSentinel पासवर्ड रीसेट करने के लिए इस कोड का उपयोग करें:",
        },
        "common": {
            "expiry": "यह कोड 5 मिनट में समाप्त हो जाएगा और केवल एक बार उपयोग किया जा सकता है।",
            "warning": "यदि आपने यह कोड नहीं माँगा है, तो इस ईमेल को अनदेखा करें। अपना OTP किसी के साथ साझा न करें।",
            "footer": "CyberSentinel — AI-संचालित साइबर सुरक्षा मंच",
        },
    },
    "mr": {
        "registration": {
            "subject": "CyberSentinel — तुमचा Gmail पत्ता पडताळा",
            "heading": "तुमचे खाते पडताळा",
            "intro": "तुमची CyberSentinel नोंदणी पूर्ण करण्यासाठी हा एक-वेळचा पडताळणी कोड वापरा:",
        },
        "google_otp": {
            "subject": "CyberSentinel — दुसऱ्या टप्प्याचा पडताळणी कोड",
            "heading": "Google साइन-इन पूर्ण करा",
            "intro": "Google ने तुमची ओळख पडताळली आहे. साइन-इन पूर्ण करण्यासाठी हा स्वतंत्र CyberSentinel कोड टाका:",
        },
        "password_reset": {
            "subject": "CyberSentinel — पासवर्ड रीसेट कोड",
            "heading": "तुमचा पासवर्ड रीसेट करा",
            "intro": "तुमचा CyberSentinel पासवर्ड रीसेट करण्यासाठी हा कोड वापरा:",
        },
        "common": {
            "expiry": "हा कोड 5 मिनिटांत कालबाह्य होईल आणि फक्त एकदाच वापरता येईल.",
            "warning": "जर तुम्ही हा कोड मागितला नसेल, तर हा ईमेल दुर्लक्षित करा. तुमचा OTP कोणाशीही शेअर करू नका.",
            "footer": "CyberSentinel — AI-आधारित सायबर सुरक्षा प्लॅटफॉर्म",
        },
    },
}


def render_otp_email(
    otp: str,
    purpose: str,
    language: str = "en",
) -> tuple[str, str, str]:
    """Return subject, plain text and HTML body for OTP email."""

    lang_pack = _OTP_COPY.get(language, _OTP_COPY["en"])
    copy = lang_pack.get(purpose, lang_pack["registration"])
    common = lang_pack["common"]

    safe_otp = html.escape(otp)

    plain_text = (
        f"{copy['heading']}\n\n"
        f"{copy['intro']}\n\n"
        f"    {otp}\n\n"
        f"{common['expiry']}\n\n"
        f"{common['warning']}\n\n"
        f"— {common['footer']}\n"
    )

    html_body = f"""\
<!doctype html>
<html lang="{html.escape(language)}">
  <body style="margin:0;padding:0;background-color:#050B18;font-family:Inter,Arial,sans-serif;color:#E2E8F0;">
    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="padding:32px 16px;">
      <tr>
        <td align="center">
          <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:480px;background-color:#0C1832;border:1px solid #1A315E;border-radius:12px;overflow:hidden;">
            <tr>
              <td style="padding:24px 28px;border-bottom:1px solid #1A315E;">
                <span style="font-size:18px;font-weight:700;color:#22D3EE;letter-spacing:0.4px;">CyberSentinel</span>
              </td>
            </tr>
            <tr>
              <td style="padding:28px;">
                <h1 style="margin:0 0 12px;font-size:20px;color:#FFFFFF;">{html.escape(copy['heading'])}</h1>
                <p style="margin:0 0 20px;font-size:14px;line-height:1.6;color:#CBD5E1;">{html.escape(copy['intro'])}</p>
                <div style="background-color:#071024;border:1px solid #22D3EE;border-radius:10px;padding:18px;text-align:center;margin-bottom:20px;">
                  <span style="font-family:'JetBrains Mono',Courier,monospace;font-size:32px;font-weight:700;letter-spacing:8px;color:#22D3EE;">{safe_otp}</span>
                </div>
                <p style="margin:0 0 12px;font-size:13px;color:#94A3B8;">{html.escape(common['expiry'])}</p>
                <p style="margin:0;font-size:12px;line-height:1.5;color:#F59E0B;">{html.escape(common['warning'])}</p>
              </td>
            </tr>
            <tr>
              <td style="padding:16px 28px;background-color:#071024;border-top:1px solid #1A315E;font-size:11px;color:#64748B;">
                {html.escape(common['footer'])}
              </td>
            </tr>
          </table>
        </td>
      </tr>
    </table>
  </body>
</html>"""

    return copy["subject"], plain_text, html_body


def send_otp_email(
    to_email: str,
    otp: str,
    purpose: str,
    language: str = "en",
) -> None:
    """Send OTP through Gmail SMTP STARTTLS."""

    settings = get_settings()

    if not settings.smtp_username or not settings.smtp_password:
        logger.error("SMTP credentials are not configured.")

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Email verification service is not configured.",
        )

    subject, plain_text, html_body = render_otp_email(
        otp,
        purpose,
        language,
    )

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = f"CyberSentinel Security <{settings.smtp_username}>"
    msg["To"] = to_email

    msg.set_content(plain_text)
    msg.add_alternative(html_body, subtype="html")

    context = ssl.create_default_context()

    try:
        logger.info(
            "Connecting to SMTP server (host=%s, port=%s).",
            settings.smtp_host,
            settings.smtp_port,
        )

        with smtplib.SMTP(
            settings.smtp_host,
            settings.smtp_port,
            timeout=20,
        ) as server:

            server.ehlo()

            logger.info("Starting SMTP TLS connection.")

            server.starttls(context=context)
            server.ehlo()

            logger.info("SMTP TLS established. Authenticating.")

            server.login(
                settings.smtp_username,
                settings.smtp_password,
            )

            logger.info("SMTP authentication successful. Sending OTP email.")

            server.send_message(msg)

        logger.info(
            "OTP email dispatched successfully (purpose=%s).",
            purpose,
        )

    except smtplib.SMTPAuthenticationError:
        logger.exception("SMTP authentication failed.")

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Could not authenticate with the email server. Verify SMTP App Password.",
        )

    except ssl.SSLError:
        logger.exception("SMTP TLS/SSL connection failed.")

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Secure email connection failed. Please try again later.",
        )

    except socket.gaierror:
        logger.exception("SMTP DNS resolution failed.")

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Email server could not be reached. Please try again later.",
        )

    except (smtplib.SMTPException, OSError) as exc:
        logger.exception(
            "SMTP delivery failed (%s): %s",
            type(exc).__name__,
            str(exc),
        )

        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Could not send the verification email right now. Please try again shortly.",
        )
