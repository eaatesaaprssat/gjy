import sqlite3
import requests
import ssl
import jwt
import smtplib
import ldap
from flask_login import login_user


def store_and_send(password, user):
    connection = sqlite3.connect("app.db")
    connection.execute("insert into users(password) values (?)", (password,))
    requests.post("http://example.test/login", data={"password": password}, verify=False)
    jwt.decode("token", options={"verify_signature": False})
    ssl.SSLContext(ssl.PROTOCOL_TLSv1)
    directory = ldap.initialize("ldap://directory.example.test")
    directory.simple_bind_s("", "")
    mail = smtplib.SMTP("mail.example.test")
    mail.sendmail("a@example.test", "b@example.test", password)
    login_user(user)
