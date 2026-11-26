"""MQTT username/password authentication using paho-mqtt."""

import math
import threading

import paho.mqtt.client as mqtt

from cred_spray.core.errors import AuthenticationNotRequiredError, UnsupportedCredentialError
from cred_spray.core.models import Credential, Target
from cred_spray.modules.base import ServiceModule


class MQTTModule(ServiceModule):
    name = "mqtt"
    default_port = 1883
    alternate_ports = [8883]

    @staticmethod
    def _connect(target: Target, timeout: int, kwargs: dict, credential: Credential | None = None) -> int:
        port = target.port or MQTTModule.default_port
        client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2)
        if credential is not None:
            client.username_pw_set(credential.username, credential.password)
        if port == 8883:
            client.tls_set(ca_certs=kwargs.get("ca_bundle"))
            if kwargs.get("insecure"):
                client.tls_insecure_set(True)
        completed = threading.Event()
        outcome = {"code": None}

        def on_connect(connected_client, _userdata, _flags, reason_code, _properties=None):
            outcome["code"] = int(reason_code)
            completed.set()
            connected_client.disconnect()

        client.on_connect = on_connect
        try:
            client.connect(target.host, port, keepalive=max(1, math.ceil(timeout)))
            client.loop_start()
            if not completed.wait(timeout + 1):
                raise TimeoutError(f"MQTT connection to {target.host}:{port} timed out")
        finally:
            client.loop_stop()
            client.disconnect()
        if outcome["code"] is None:
            raise RuntimeError("MQTT broker closed the connection without a CONNACK result")
        return outcome["code"]

    def test_credential(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> bool:
        if credential.is_hash:
            raise UnsupportedCredentialError("MQTT authentication requires a password, not an NT hash")
        anonymous_code = self._connect(target, timeout, kwargs)
        if anonymous_code == 0:
            raise AuthenticationNotRequiredError("MQTT broker accepts anonymous connections")
        if anonymous_code not in {4, 5}:
            raise RuntimeError(f"MQTT anonymous probe returned CONNACK reason {anonymous_code}")
        code = self._connect(target, timeout, kwargs, credential)
        if code == 0:
            return True
        if code in {4, 5}:
            return False
        raise RuntimeError(f"MQTT authentication returned CONNACK reason {code}")

    def verify_access(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> str | None:
        return "MQTT broker accepted the supplied username and password"
