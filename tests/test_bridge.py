import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
with patch.dict(os.environ, {"PRODUCT_ID": "test-product", "DEVICE_ID": "test-device"}, clear=True):
    import bridge


class BridgeTests(unittest.TestCase):
    def test_discovery_requires_unique_match(self):
        lamp = {"deviceId": "one", "productId": "lamp", "deviceName": "MLS 4100"}
        other = dict(lamp, deviceId="two", deviceName="Escritório")
        self.assertEqual(bridge.select_device([lamp, other], None, None, None), ("lamp", "one"))
        self.assertEqual(bridge.select_device([lamp, other], None, None, "Escritório"), ("lamp", "two"))
        with self.assertRaises(bridge.AuthError):
            bridge.select_device([lamp, dict(lamp, deviceId="two")], None, None, None)

    def test_multiple_devices_from_list_command_format(self):
        devices = [
            {"productId": "lamp", "deviceId": device_id, "deviceName": name}
            for device_id, name in (("one", "Sala"), ("two", "Quarto"))
        ]
        with patch.dict(os.environ, {"INTELBRAS_DEVICES": json.dumps(devices)}, clear=True):
            self.assertEqual(bridge.configured_devices(None),
                             [("lamp", "one", "Sala"), ("lamp", "two", "Quarto")])

    def test_multiple_devices_by_name_use_one_listing(self):
        auth = Mock()
        auth.list_devices.return_value = [
            {"productId": "lamp", "deviceId": "one", "deviceName": "Sala"},
            {"productId": "lamp", "deviceId": "two", "deviceName": "Quarto"},
        ]
        with patch.dict(os.environ, {"INTELBRAS_DEVICE_NAMES": "Sala, Quarto"}, clear=True):
            self.assertEqual(bridge.configured_devices(auth),
                             [("lamp", "one", "Sala"), ("lamp", "two", "Quarto")])
        auth.list_devices.assert_called_once_with()

    def test_local_topics_are_distinct(self):
        with patch.object(bridge.mqtt, "Client"):
            first = bridge.LocalBridge("one", "Sala", None)
            second = bridge.LocalBridge("two", "Quarto", None)
        self.assertEqual(first.command_topic, "intelbras_mls4100/one/set")
        self.assertEqual(second.command_topic, "intelbras_mls4100/two/set")
        self.assertNotEqual(first.discovery_topic, second.discovery_topic)

    def test_power_command(self):
        cache = bridge._default_cache()
        props, silence = bridge.command_to_properties({"state": "ON"}, cache)
        self.assertEqual(props, {bridge.REF_POWER: 1})
        self.assertIsNone(silence)
        self.assertEqual(bridge.cache_to_state(cache)["state"], "ON")

    def test_color_mode_switch_and_adjustment(self):
        cache = bridge._default_cache()
        command = {"color": {"h": 120, "s": 80}, "brightness": 128}
        props, silence = bridge.command_to_properties(command, cache)
        self.assertEqual(props[bridge.REF_MODE_TRIGGER], 1)
        self.assertEqual(props[bridge.REF_LIGHTNESS], 50)
        self.assertIsNone(silence)
        _, silence = bridge.command_to_properties(command, cache)
        self.assertIn(bridge.REF_HUE, silence)
        self.assertEqual(bridge.cache_to_state(cache)["color_mode"], "hs")

    def test_cloud_connection_verifies_tls(self):
        with patch.object(bridge.mqtt, "Client") as client:
            bridge.CloudBridge(object(), "test-device")
        client.return_value.tls_set.assert_called_once_with(ca_certs=str(bridge.DEFAULT_CLOUD_CA))
        client.return_value.tls_insecure_set.assert_not_called()

    def test_account_credentials_are_required(self):
        with patch.object(bridge, "ACCOUNT_USERNAME", None), patch.object(
            bridge, "ACCOUNT_PASSWORD", None
        ), patch.dict(os.environ, {"INTELBRAS_TERMINAL_ID": "synthetic"}):
            with self.assertRaises(bridge.AuthError):
                bridge.make_account_auth()


if __name__ == "__main__":
    unittest.main()
