import ssl
import jwt
import smtplib


def verify_and_send(token, key, message):
    claims = jwt.decode(token, key, algorithms=["RS256"], options={"verify_signature": True})
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    mail = smtplib.SMTP_SSL("mail.example.test")
    mail.sendmail("a@example.test", "b@example.test", message)
    return claims
