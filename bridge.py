"""Intelbras MLS 4100 cloud API to Home Assistant MQTT bridge."""
import argparse
import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import string
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import paho.mqtt.client as mqtt

from cloud_auth import AccountAuth, AuthError, client_ua_from_env

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger("intelbras-bridge")

DEFAULT_CLOUD_CA = Path(__file__).resolve().parent / "certs" / "dahua-root-ca.pem"
CLOUD_TOPIC_REQUEST = "iot_request"
CLOUD_TOPIC_RESPONSE = "iot_response"

ACCOUNT_USERNAME = os.environ.get("INTELBRAS_USERNAME")
ACCOUNT_PASSWORD = os.environ.get("INTELBRAS_PASSWORD")


def make_account_auth():
    return AccountAuth(ACCOUNT_USERNAME, ACCOUNT_PASSWORD, client_ua_from_env())


LAMP_NAME = os.environ.get("LAMP_NAME", "Intelbras MLS 4100")

LOCAL_MQTT_HOST = os.environ.get("LOCAL_MQTT_HOST", "mosquitto")
LOCAL_MQTT_PORT = int(os.environ.get("LOCAL_MQTT_PORT", "1883"))
LOCAL_MQTT_USERNAME = os.environ.get("LOCAL_MQTT_USERNAME")
LOCAL_MQTT_PASSWORD = os.environ.get("LOCAL_MQTT_PASSWORD")

POLL_INTERVAL_SECONDS = float(os.environ.get("POLL_INTERVAL_SECONDS", "20"))
# Agrupa ajustes de cor e brilho. Trocas de modo e liga/desliga são imediatas.
COMMAND_DEBOUNCE_SECONDS = float(os.environ.get("COMMAND_DEBOUNCE_SECONDS", "0.15"))

REF_POWER = "11900"
REF_BRIGHTNESS = "1002"
REF_COLOR_TEMP = "1003"
REF_HUE = "1004"
REF_SATURATION = "1005"
REF_LIGHTNESS = "1006"
REF_MODE = "1007"
POLL_REF_IDS = [REF_POWER, REF_BRIGHTNESS, REF_COLOR_TEMP, REF_HUE, REF_SATURATION, REF_LIGHTNESS, REF_MODE]

MIN_KELVIN = int(os.environ.get("MIN_KELVIN", "3000"))
MAX_KELVIN = int(os.environ.get("MAX_KELVIN", "6000"))

def select_device(devices, product_id, device_id, device_name):
    matches = set()
    for device in devices:
        if not isinstance(device, dict):
            continue
        product = device.get("productId")
        identifier = device.get("deviceId")
        if not all(isinstance(value, str) and value and not any(
            char in value for char in "/+#\x00"
        ) for value in (product, identifier)):
            continue
        if product_id and product != product_id or device_id and identifier != device_id:
            continue
        name = str(device.get("deviceName", "")).strip().casefold()
        if device_name:
            if name != device_name.strip().casefold():
                continue
        elif not (product_id or device_id) and "mls4100" not in "".join(name.split()):
            continue
        matches.add((product, identifier))
    if len(matches) != 1:
        raise AuthError(
            "A listagem precisa identificar uma única lâmpada. "
            "Use um nome único no Mibo Smart para cada lâmpada "
            "ou informe PRODUCT_ID e DEVICE_ID."
        )
    return matches.pop()


def configured_devices(account_auth):
    raw = os.environ.get("INTELBRAS_DEVICES")
    if raw:
        try:
            devices = json.loads(raw)
            if not isinstance(devices, list) or not devices:
                raise ValueError
            seen = set()
            result = []
            for device in devices:
                product, identifier = device["productId"], device["deviceId"]
                name = device.get("deviceName", LAMP_NAME)
                if not all(isinstance(value, str) and value.strip()
                           for value in (product, identifier, name)):
                    raise ValueError
                if identifier in seen or any(char in identifier for char in "/+#\x00"):
                    raise ValueError
                seen.add(identifier)
                result.append((product, identifier, name))
            return result
        except (ValueError, TypeError, KeyError):
            raise AuthError("INTELBRAS_DEVICES deve listar pares de IDs com deviceId distintos") from None

    names = os.environ.get("INTELBRAS_DEVICE_NAMES")
    if names:
        selected_names = [name.strip() for name in names.split(",") if name.strip()]
        if not selected_names:
            raise AuthError("Informe pelo menos um nome em INTELBRAS_DEVICE_NAMES")
        devices = account_auth.list_devices()
        selected = []
        seen = set()
        for name in selected_names:
            product, identifier = select_device(devices, None, None, name)
            if identifier not in seen:
                seen.add(identifier)
                selected.append((product, identifier, name))
        return selected

    product = os.environ.get("PRODUCT_ID")
    identifier = os.environ.get("DEVICE_ID")
    if not (product and identifier):
        product, identifier = select_device(
            account_auth.list_devices(), product, identifier,
            os.environ.get("INTELBRAS_DEVICE_NAME"),
        )
    return [(product, identifier, LAMP_NAME)]


def _random_nonce(length=32):
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


def _iso_date():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _build_cloud_credentials(session):
    nonce = _random_nonce(32)
    date = _iso_date()
    canonical = (
        f"x-pcs-client-ua:{session.client_ua}\n"
        f"x-pcs-date:{date}\n"
        f"x-pcs-nonce:{nonce}\n"
        f"x-pcs-username:{session.username}\n"
    )
    signature = base64.b64encode(
        hmac.new(session.signing_key.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).digest()
    ).decode("ascii")
    password_obj = {
        "x-pcs-conn-type": "main",
        "x-pcs-nonce": nonce,
        "x-pcs-date": date,
        "x-pcs-signature": signature,
        "x-pcs-username": session.username,
        "x-pcs-client-ua": session.client_ua,
    }
    return "Authorization: x-pcs-signature", json.dumps(password_obj)


class CloudBridge:
    """Sessão MQTT assinada e auto-reconectante com a nuvem da Intelbras."""

    def __init__(self, account_auth, first_device_id):
        self.account_auth = account_auth
        client_id = "ha-bridge-" + hashlib.sha1(first_device_id.encode()).hexdigest()[:16]
        self.client = mqtt.Client(
            client_id=client_id,
            protocol=mqtt.MQTTv311,
            reconnect_on_failure=False,
            callback_api_version=mqtt.CallbackAPIVersion.VERSION2,
        )
        self.client.tls_set(ca_certs=os.environ.get("CLOUD_CA_FILE") or str(DEFAULT_CLOUD_CA))
        self.client.on_connect = self._on_connect
        self.client.on_disconnect = self._on_disconnect
        self.client.on_subscribe = self._on_subscribe
        self.client.on_message = self._on_message
        self._seq = 1
        self._seq_lock = threading.Lock()
        self._connected = threading.Event()
        self._session_accepted = False
        self._subscribe_at = None
        self._pending = {}  # seq -> dict com threading.Event/resultado
        self._pending_lock = threading.Lock()

    def _on_connect(self, client, userdata, flags, reason_code, properties=None):
        if reason_code == 0 or str(reason_code) == "Success":
            # The broker may close the socket if SUBSCRIBE follows CONNACK immediately.
            self._subscribe_at = time.monotonic() + 1.0
        else:
            log.warning("falha ao conectar na nuvem: %s", reason_code)

    def _on_subscribe(self, client, userdata, mid, reason_codes, properties):
        if reason_codes and all(not code.is_failure for code in reason_codes):
            log.info("conectado à nuvem")
            self._session_accepted = True
            self._connected.set()
        else:
            log.warning("assinatura MQTT rejeitada pela nuvem")
            client.disconnect()

    def _on_disconnect(self, client, userdata, *args):
        log.warning("cloud disconnected")
        self._connected.clear()

    def _connection_loop(self):
        # A reconexão faz novo login para evitar reutilizar credenciais temporárias.
        delay = 30
        while True:
            self._session_accepted = False
            self._subscribe_at = None
            try:
                session = self.account_auth.login()
                username, password = _build_cloud_credentials(session)
                self.client.username_pw_set(username, password)
                self.client.connect(session.broker_host, session.broker_port, keepalive=30)
                while self.client.loop(timeout=0.25) == mqtt.MQTT_ERR_SUCCESS:
                    if self._subscribe_at is None or time.monotonic() < self._subscribe_at:
                        continue
                    self._subscribe_at = None
                    result, _ = self.client.subscribe(CLOUD_TOPIC_RESPONSE)
                    if result != mqtt.MQTT_ERR_SUCCESS:
                        break
            except AuthError as exc:
                log.warning("cloud authentication: %s", exc)
            except Exception as exc:
                # Transport exceptions may contain request data.
                log.warning("cloud connection failed (%s)", type(exc).__name__)
            finally:
                self._connected.clear()
                self.client.disconnect()
            if self._session_accepted:
                delay = 30
            log.info("retrying cloud login in %ss", delay)
            time.sleep(delay)
            delay = min(delay * 2, 300)

    def _on_message(self, client, userdata, msg):
        try:
            data = json.loads(msg.payload.decode("utf-8"))
        except Exception:
            return
        seq = data.get("seq")
        with self._pending_lock:
            waiter = self._pending.pop(seq, None)
        if waiter is not None:
            waiter["response"] = data
            waiter["event"].set()

    def start(self):
        threading.Thread(target=self._connection_loop, daemon=True).start()
        self._connected.wait(timeout=10)

    def _next_seq(self):
        with self._seq_lock:
            v = self._seq
            self._seq += 1
            return v

    def set_properties(self, product_id, device_id, properties: dict, silence_ids=None):
        seq = self._next_seq()
        params = {"productId": product_id, "deviceId": device_id, "properties": properties}
        if silence_ids:
            params["requirements"] = {"silence": silence_ids}
        payload = json.dumps({"api": "iot.control.SetProperties", "params": params, "seq": seq})
        self.client.publish(CLOUD_TOPIC_REQUEST, payload, qos=1)

    def get_properties(self, product_id, device_id, ref_ids, timeout=8):
        seq = self._next_seq()
        event = threading.Event()
        waiter = {"event": event, "response": None}
        with self._pending_lock:
            self._pending[seq] = waiter
        payload = json.dumps(
            {
                "api": "iot.control.GetProperties",
                "params": {"productId": product_id, "deviceId": device_id, "properties": ref_ids},
                "seq": seq,
            }
        )
        self.client.publish(CLOUD_TOPIC_REQUEST, payload, qos=1)
        if event.wait(timeout):
            resp = waiter["response"]
            try:
                return resp["params"]["data"]["properties"]
            except (KeyError, TypeError):
                return None
        with self._pending_lock:
            self._pending.pop(seq, None)
        return None


class LocalBridge:
    """Cliente MQTT simples falando com o broker local para descoberta do HA."""

    def __init__(self, device_id, name, on_command):
        self.name = name
        self.object_id = f"intelbras_mls4100_{device_id}"
        self.discovery_topic = f"homeassistant/light/{self.object_id}/config"
        base_topic = f"intelbras_mls4100/{device_id}"
        self.state_topic = f"{base_topic}/state"
        self.command_topic = f"{base_topic}/set"
        self.availability_topic = f"{base_topic}/availability"
        self.client = mqtt.Client(
            client_id=f"intelbras-bridge-{device_id}",
            callback_api_version=mqtt.CallbackAPIVersion.VERSION2,
        )
        if LOCAL_MQTT_USERNAME:
            self.client.username_pw_set(LOCAL_MQTT_USERNAME, LOCAL_MQTT_PASSWORD)
        self.client.will_set(self.availability_topic, "offline", retain=True)
        self.client.on_connect = self._on_connect
        self._on_command = on_command

    def _on_connect(self, client, userdata, flags, reason_code, properties=None):
        log.info("conectado ao broker local")
        client.subscribe(self.command_topic)
        self._publish_discovery()
        client.publish(self.availability_topic, "online", retain=True)
        client.message_callback_add(self.command_topic, lambda c, u, m: self._on_command(m.payload))

    def _publish_discovery(self):
        config = {
            "name": self.name,
            "unique_id": self.object_id,
            "schema": "json",
            "command_topic": self.command_topic,
            "state_topic": self.state_topic,
            "availability_topic": self.availability_topic,
            "brightness": True,
            "supported_color_modes": ["color_temp", "hs"],
            "color_temp_kelvin": True,
            "min_kelvin": MIN_KELVIN,
            "max_kelvin": MAX_KELVIN,
            "qos": 0,
            "retain": False,
            "device": {
                "identifiers": [self.object_id],
                "name": self.name,
                "manufacturer": "Intelbras",
                "model": "MLS 4100",
            },
        }
        self.client.publish(self.discovery_topic, json.dumps(config), retain=True)

    def start(self):
        self.client.connect(LOCAL_MQTT_HOST, LOCAL_MQTT_PORT, keepalive=30)
        self.client.loop_start()

    def publish_state(self, state: dict):
        self.client.publish(self.state_topic, json.dumps(state), retain=False)


def _default_cache() -> dict:
    return {
        "is_on": False,
        "color_mode": "color_temp",
        # O modo comandado é usado para detectar trocas pelo gatilho 1010.
        "commanded_mode": "color_temp",
        # A nuvem pode retornar dados antigos logo após um comando.
        "last_command_at": 0.0,
        "white_brightness": 100,
        "kelvin": MIN_KELVIN,
        "hue": 0,
        "sat": 100,
        "lightness": 100,
    }


def cache_to_state(cache: dict) -> dict:
    """Monta o estado MQTT JSON de luz do HA direto a partir do cache, para
    publicação otimista/instantânea logo depois de enviar um comando."""
    color_mode = cache["color_mode"]
    brightness_pct = cache["lightness"] if color_mode == "hs" else cache["white_brightness"]
    state = {
        "state": "ON" if cache["is_on"] else "OFF",
        "brightness": round(brightness_pct / 100 * 255),
        "color_mode": color_mode,
    }
    if color_mode == "hs":
        state["color"] = {"h": cache["hue"], "s": cache["sat"]}
    else:
        state["color_temp"] = cache["kelvin"]
    return state


POLL_GRACE_SECONDS = 5.0


def properties_to_state(props: dict, cache: dict) -> dict:
    """Converte as propriedades refId brutas do dispositivo num estado MQTT
    JSON de luz do HA.

    Atualiza `cache` no local com os últimos valores conhecidos, para que
    comandos futuros (ex.: um liga simples, sem cor/brilho) reflitam o
    último estado real conhecido.
    """
    cache["is_on"] = props.get(REF_POWER) == 1

    # O refId 1007 é inconsistente. Inferimos o modo pelas mudanças em 1003 ou 1004-1006.
    new_kelvin = props.get(REF_COLOR_TEMP, cache["kelvin"])
    new_hue = props.get(REF_HUE, cache["hue"])
    new_sat = props.get(REF_SATURATION, cache["sat"])
    new_lightness = props.get(REF_LIGHTNESS, cache["lightness"])

    white_changed = new_kelvin != cache["kelvin"]
    hs_changed = (new_hue, new_sat, new_lightness) != (cache["hue"], cache["sat"], cache["lightness"])

    if white_changed and not hs_changed:
        device_mode = "color_temp"
    elif hs_changed and not white_changed:
        device_mode = "hs"
    else:
        device_mode = None  # nada mudou, ou os dois mudaram (ambíguo) -- não decide o modo exibido

    in_grace = (time.time() - cache["last_command_at"]) < POLL_GRACE_SECONDS
    if in_grace and device_mode is not None and device_mode != cache["commanded_mode"]:
        # Durante a janela de tolerância, mantenha o estado comandado.
        return cache_to_state(cache)

    if device_mode is not None:
        cache["color_mode"] = device_mode
        cache["commanded_mode"] = device_mode
    cache["white_brightness"] = props.get(REF_BRIGHTNESS, cache["white_brightness"])
    cache["kelvin"] = new_kelvin
    cache["hue"] = new_hue
    cache["sat"] = new_sat
    cache["lightness"] = new_lightness

    return cache_to_state(cache)


REF_MODE_TRIGGER = "1010"


def command_to_properties(command: dict, cache: dict) -> tuple[dict, list]:
    """Converte um comando MQTT JSON de luz do HA em propriedades refId do
    dispositivo.

    A primeira escrita após uma troca de modo inclui o gatilho de modo.
    Ajustes dentro do mesmo modo usam os identificadores de silenciamento.
    """
    properties = {}
    silence_ids = None

    if "color" in command and "h" in command["color"]:
        switching = cache["commanded_mode"] != "hs"
        cache["commanded_mode"] = "hs"
        cache["color_mode"] = "hs"
        cache["hue"] = round(command["color"]["h"])
        cache["sat"] = round(command["color"].get("s", cache["sat"]))
        if "brightness" in command:
            cache["lightness"] = round(command["brightness"] / 255 * 100)
        properties[REF_HUE] = cache["hue"]
        properties[REF_SATURATION] = cache["sat"]
        properties[REF_LIGHTNESS] = cache["lightness"]
        if switching:
            properties[REF_MODE_TRIGGER] = 1
        else:
            silence_ids = [REF_HUE, REF_SATURATION, REF_LIGHTNESS, REF_MODE_TRIGGER]

    elif "color_temp" in command:
        switching = cache["commanded_mode"] != "color_temp"
        cache["commanded_mode"] = "color_temp"
        cache["color_mode"] = "color_temp"
        cache["kelvin"] = round(command["color_temp"])
        if "brightness" in command:
            cache["white_brightness"] = round(command["brightness"] / 255 * 100)
        properties[REF_COLOR_TEMP] = cache["kelvin"]
        properties[REF_BRIGHTNESS] = cache["white_brightness"]
        if switching:
            properties[REF_MODE_TRIGGER] = 0
        else:
            silence_ids = [REF_BRIGHTNESS, REF_COLOR_TEMP, REF_MODE_TRIGGER]

    elif "brightness" in command:
        pct = round(command["brightness"] / 255 * 100)
        if cache["commanded_mode"] == "hs":
            cache["lightness"] = pct
            properties[REF_HUE] = cache["hue"]
            properties[REF_SATURATION] = cache["sat"]
            properties[REF_LIGHTNESS] = cache["lightness"]
            silence_ids = [REF_HUE, REF_SATURATION, REF_LIGHTNESS, REF_MODE_TRIGGER]
        else:
            cache["white_brightness"] = pct
            properties[REF_BRIGHTNESS] = cache["white_brightness"]

    if "state" in command:
        cache["is_on"] = command["state"] == "ON"
        properties[REF_POWER] = 1 if cache["is_on"] else 0

    return properties, silence_ids


def start_lamp(cloud, product_id, device_id, name):
    state_lock = threading.Lock()
    cache = _default_cache()
    poll_trigger = threading.Event()

    local = None

    _db_pending: dict = {}       # {"props": ..., "silence_ids": ...} ou vazio
    _db_timer: list = [None]     # lista de 1 elemento para mutação em closure
    _db_lock = threading.Lock()

    def _flush_to_cloud():
        with _db_lock:
            if not _db_pending:
                return
            props = _db_pending.pop("props")
            silence_ids = _db_pending.pop("silence_ids")
            _db_timer[0] = None
        log.info("enviando para nuvem (debounce): %s", props)
        cloud.set_properties(product_id, device_id, props, silence_ids=silence_ids)
        poll_trigger.set()

    def on_local_command(raw_payload):
        try:
            command = json.loads(raw_payload.decode("utf-8"))
        except Exception:
            log.warning("payload de comando inválido")
            return
        with state_lock:
            properties, silence_ids = command_to_properties(command, cache)
            cache["last_command_at"] = time.time()
            optimistic_state = cache_to_state(cache)

        local.publish_state(optimistic_state)

        # Envie trocas de modo e liga/desliga imediatamente.
        if silence_ids is None:
            with _db_lock:
                if _db_timer[0] is not None:
                    _db_timer[0].cancel()
                    _db_timer[0] = None
                _db_pending.clear()
            log.info("enviando para nuvem (imediato): %s", properties)
            cloud.set_properties(product_id, device_id, properties, silence_ids=None)
            poll_trigger.set()
        else:
            with _db_lock:
                _db_pending["props"] = properties
                _db_pending["silence_ids"] = silence_ids
                if _db_timer[0] is not None:
                    _db_timer[0].cancel()
                t = threading.Timer(COMMAND_DEBOUNCE_SECONDS, _flush_to_cloud)
                t.daemon = True
                t.start()
                _db_timer[0] = t

    local = LocalBridge(device_id, name, on_local_command)
    local.start()

    def poll():
        while True:
            triggered = poll_trigger.wait(timeout=POLL_INTERVAL_SECONDS)
            if triggered:
                poll_trigger.clear()
                time.sleep(1.5)  # Aguarda a aplicação na nuvem.
            props = cloud.get_properties(product_id, device_id, POLL_REF_IDS)
            if props:
                with state_lock:
                    state = properties_to_state(props, cache)
                local.publish_state(state)
            else:
                log.warning("poll de GetProperties não teve resposta")

    worker = threading.Thread(target=poll, daemon=True)
    worker.start()
    return worker


def main():
    account_auth = make_account_auth()
    devices = configured_devices(account_auth)
    cloud = CloudBridge(account_auth, devices[0][1])
    cloud.start()
    workers = [start_lamp(cloud, *device) for device in devices]
    log.info("bridge rodando com %d lâmpada(s)", len(workers))
    for worker in workers:
        worker.join()


def list_devices():
    devices = make_account_auth().list_devices()
    fields = ("deviceName", "productId", "deviceId")
    result = [
        {field: device.get(field) for field in fields}
        for device in devices
        if isinstance(device, dict)
    ]
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Bridge MQTT da Intelbras MLS 4100")
    parser.add_argument("--list-devices", action="store_true",
                        help="lista os dispositivos da conta e encerra")
    args = parser.parse_args()
    try:
        if args.list_devices:
            list_devices()
        else:
            main()
    except AuthError as exc:
        log.error("configuração de autenticação: %s", exc)
        sys.exit(1)
    except KeyError as exc:
        log.error("variável de ambiente obrigatória ausente: %s", exc)
        sys.exit(1)
