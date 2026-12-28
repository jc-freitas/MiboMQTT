"""Account authentication for the Intelbras/Easy4IP cloud (no app required)."""
import base64
import hashlib
import hmac
import json
import os
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


class AuthError(RuntimeError):
    """Safe to log: never includes response bodies or credentials."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # Never forward signed account headers to a redirect target.


def md5_text(value):
    return hashlib.md5(value.encode("utf-8")).hexdigest()


def signed_request(base_url, api, data, username, key, client_ua, session_id=None):
    path = "/pcs/v1/" + api
    body = json.dumps({"data": data}, separators=(",", ":"), ensure_ascii=False).encode()
    content_type = "application/json; charset=utf-8"
    digest = base64.b64encode(hashlib.md5(body).digest()).decode()
    headers = {
        "x-pcs-apiver": "191204",
        "x-pcs-client-ua": client_ua,
        "x-pcs-date": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "x-pcs-nonce": secrets.token_hex(16),
    }
    if session_id is not None:
        headers["x-pcs-session-id"] = session_id
    headers["x-pcs-username"] = username
    canonical = "\n".join([
        "POST", path, digest, content_type,
        *(f"{name}:{value}" for name, value in headers.items()), "",
    ])
    headers["x-pcs-signature"] = base64.b64encode(
        hmac.new(key.encode(), canonical.encode(), hashlib.sha256).digest()
    ).decode()
    headers["Content-MD5"] = digest
    headers["Content-Type"] = content_type
    return Request(base_url.rstrip("/") + path, body, headers, method="POST")


def service_url(value):
    url = value if "://" in value else "https://" + value
    parsed = urlsplit(url)
    # Routes arrive in a cloud response; restrict where account credentials may go.
    if (parsed.scheme != "https" or not parsed.hostname
            or not parsed.hostname.endswith(".easy4ipcloud.com")
            or parsed.username or parsed.password or parsed.query or parsed.fragment
            or parsed.path not in ("", "/") or parsed.port not in (None, 443)):
        raise AuthError("rota HTTPS da nuvem inválida")
    return url.rstrip("/")


@dataclass(frozen=True)
class CloudSession:
    username: str
    signing_key: str = field(repr=False)
    client_ua: str = field(repr=False)
    broker_host: str
    broker_port: int


class AccountAuth:
    def __init__(self, username, password, client_ua, *,
                 base_url="https://app-br.easy4ipcloud.com", timeout=15):
        if not username or not password:
            raise AuthError("configure INTELBRAS_USERNAME e INTELBRAS_PASSWORD juntos")
        self.username = username
        self.password = password
        self.client_ua = client_ua
        self.base_url = service_url(base_url)
        self.timeout = timeout
        self._opener = build_opener(_NoRedirect())

    def _call(self, base_url, api, data, username, key, session_id=None):
        request = signed_request(base_url, api, data, username, key, self.client_ua, session_id)
        try:
            with self._opener.open(request, timeout=self.timeout) as response:
                payload = json.loads(response.read(1024 * 1024))
        except HTTPError as exc:
            raise AuthError(f"{api}: HTTP {exc.code}") from None
        except (URLError, OSError, ValueError):
            raise AuthError(f"{api}: falha de transporte ou resposta inválida") from None
        if not isinstance(payload, dict):
            raise AuthError(f"{api}: resposta inválida")
        code = payload.get("code")
        if str(code) != "10000":
            # Vendor descriptions can echo account data. Log only numeric codes.
            safe_code = str(code) if str(code).isdigit() else "desconhecido"
            raise AuthError(f"{api}: código {safe_code}; confira credenciais/verificação da conta")
        if not isinstance(payload.get("data"), dict):
            raise AuthError(f"{api}: resposta sem data")
        return payload["data"]

    def _login(self):
        token_data = self._call(
            self.base_url, "user.account.GetToken",
            {"gpsInfo": {"latitude": 0.0, "longitude": 0.0}},
            "account\\" + self.username, md5_text(md5_text(self.password)),
        )
        try:
            token, username, session_id = (
                token_data[name] for name in ("token", "username", "sessionId")
            )
            if not all(isinstance(v, str) and v for v in (token, username, session_id)):
                raise ValueError
        except (KeyError, ValueError):
            raise AuthError("GetToken: token, username ou sessionId ausente") from None
        route = service_url(token_data.get("entryUrlV2") or self.base_url)
        login_data = self._call(
            route, "user.account.Login", {"timezoneOffset": 0},
            "uuid\\" + username, md5_text(token), session_id,
        )
        address = (login_data.get("mqttServer") or {}).get("sslAddr")
        try:
            broker = urlsplit(address if "://" in address else "ssl://" + address)
            if not broker.hostname or broker.username or broker.password:
                raise ValueError
            host, port = broker.hostname, broker.port or 8883
        except (AttributeError, TypeError, ValueError):
            raise AuthError("Login: endereço MQTT TLS ausente ou inválido") from None
        session = CloudSession("uuid\\" + username, token, self.client_ua, host, port)
        return session, route, session_id

    def login(self):
        session, _, _ = self._login()
        return session

    def list_devices(self):
        session, route, session_id = self._login()
        devices = []
        limit = 128
        while True:
            data = self._call(
                route, "device.list.BasicList",
                {"familyId": "-1", "transferStr": "", "offset": len(devices),
                 "limit": limit, "roomId": "-1"},
                session.username, md5_text(session.signing_key), session_id,
            )
            page = data.get("deviceList")
            if not isinstance(page, list):
                raise AuthError("device.list.BasicList: lista de dispositivos inválida")
            if page and page == devices[-limit:]:
                raise AuthError("device.list.BasicList: paginação repetida")
            devices.extend(page)
            if len(page) < limit:
                return devices



def client_ua_from_env():
    terminal_id = os.environ.get("INTELBRAS_TERMINAL_ID")
    if not terminal_id:
        raise AuthError("configure INTELBRAS_TERMINAL_ID com um identificador estável (ex.: uuid)")
    ua = {
        "clientType": "phone", "clientVersion": "V3.0.1", "clientOV": "Android 11",
        "clientOS": "Android", "terminalModel": "Home Assistant", "terminalName": "Home Assistant",
        "terminalId": terminal_id, "ttid": md5_text(terminal_id), "terminalBrand": "Android",
        "appid": "Intelbrasphone25aa", "project": "Intelbras9be0d3bb",
        "language": "pt_BR", "clientProtocolVersion": "V7.4.7", "timezoneOffset": "0",
    }
    return base64.b64encode(json.dumps(ua, separators=(",", ":")).encode()).decode()
