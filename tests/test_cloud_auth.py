import base64
import hashlib
import hmac
import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cloud_auth import AccountAuth, AuthError, client_ua_from_env, md5_text, service_url, signed_request


class AuthTests(unittest.TestCase):
    def test_stable_terminal_identity(self):
        with patch.dict(os.environ, {"INTELBRAS_TERMINAL_ID": "synthetic-stable-id"}, clear=True):
            first = client_ua_from_env()
            self.assertEqual(first, client_ua_from_env())
        ua = json.loads(base64.b64decode(first))
        self.assertEqual(ua["terminalId"], "synthetic-stable-id")
        self.assertNotIn("userId", ua)

    def test_signature_covers_exact_wire_body_and_session(self):
        request = signed_request(
            "https://app-br.easy4ipcloud.com", "user.account.Login",
            {"timezoneOffset": 0}, "uuid\\synthetic", "synthetic-key", "synthetic-ua", "session",
        )
        headers = {k.lower(): v for k, v in request.header_items()}
        self.assertEqual(request.data, b'{"data":{"timezoneOffset":0}}')
        self.assertEqual(headers["content-md5"], base64.b64encode(hashlib.md5(request.data).digest()).decode())
        canonical = "\n".join([
            "POST", "/pcs/v1/user.account.Login", headers["content-md5"], headers["content-type"],
            *(f"{k}:{headers[k]}" for k in (
                "x-pcs-apiver", "x-pcs-client-ua", "x-pcs-date", "x-pcs-nonce",
                "x-pcs-session-id", "x-pcs-username",
            )), "",
        ])
        self.assertEqual(headers["x-pcs-signature"], base64.b64encode(
            hmac.new(b"synthetic-key", canonical.encode(), hashlib.sha256).digest()).decode())

    def test_login_exchanges_account_password_for_mqtt_token(self):
        auth = AccountAuth("synthetic@example.invalid", "password", "ua")
        replies = [
            {"token": "fresh-token", "username": "fresh-user", "sessionId": "session",
             "entryUrlV2": "https://app-br.easy4ipcloud.com:443"},
            {"mqttServer": {"sslAddr": "ssl://mqtt.easy4ipcloud.com:8883"}},
        ]
        with patch.object(auth, "_call", side_effect=replies) as call:
            session = auth.login()
        first, second = [c.args for c in call.call_args_list]
        self.assertEqual(first[3:5], ("account\\synthetic@example.invalid", md5_text(md5_text("password"))))
        self.assertEqual(second[3:6], ("uuid\\fresh-user", md5_text("fresh-token"), "session"))
        self.assertEqual(session.username, "uuid\\fresh-user")
        self.assertEqual(session.signing_key, "fresh-token")
        self.assertEqual((session.broker_host, session.broker_port), ("mqtt.easy4ipcloud.com", 8883))
        self.assertNotIn("fresh-token", repr(session))

    def test_new_login_does_not_reuse_previous_token(self):
        auth = AccountAuth("synthetic", "password", "ua")
        with patch.object(auth, "_call", side_effect=[
            {"token": "one", "username": "u1", "sessionId": "s1"},
            {"mqttServer": {"sslAddr": "mqtt.easy4ipcloud.com:8883"}},
            {"token": "two", "username": "u2", "sessionId": "s2"},
            {"mqttServer": {"sslAddr": "mqtt.easy4ipcloud.com:8883"}},
        ]):
            self.assertNotEqual(auth.login().signing_key, auth.login().signing_key)

    def test_invalid_routes_are_rejected(self):
        for value in ("http://app-br.easy4ipcloud.com", "https://evil.invalid",
                      "https://app-br.easy4ipcloud.com.evil.invalid", "https://user:secret@app-br.easy4ipcloud.com"):
            with self.subTest(value=value), self.assertRaises(AuthError):
                service_url(value)

    def test_cloud_error_does_not_echo_credentials(self):
        auth = AccountAuth("synthetic", "password", "ua")
        response = unittest.mock.MagicMock()
        response.read.return_value = json.dumps({"code": 12002, "desc": "SECRET"}).encode()
        auth._opener = unittest.mock.MagicMock()
        auth._opener.open.return_value.__enter__.return_value = response
        with self.assertRaises(AuthError) as error:
            auth._call(auth.base_url, "user.account.GetToken", {}, "u", "key")
        self.assertIn("12002", str(error.exception))
        self.assertNotIn("SECRET", str(error.exception))


if __name__ == "__main__":
    unittest.main()
