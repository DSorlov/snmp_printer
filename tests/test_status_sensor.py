"""Check that the status sensor accepts every printer status."""

import unittest
from unittest.mock import MagicMock, patch

from custom_components.snmp_printer.const import OID_PRINTER_STATUS
from custom_components.snmp_printer.sensor import PrinterStatusSensor
from custom_components.snmp_printer.snmp_client import SNMPClient


class StatusSensorTest(unittest.IsolatedAsyncioTestCase):
    """Run the client against fixed SNMP values."""

    def setUp(self) -> None:
        """Create a client that never touches the network."""
        self.client = SNMPClient("192.0.2.10")

    async def test_every_printer_status_is_a_valid_option(self) -> None:
        """An ENUM sensor raises an error for states it does not list."""
        for value, expected in (
            (None, "unknown"),
            ("1", "other"),
            ("2", "unknown"),
            ("3", "idle"),
            ("4", "printing"),
            ("5", "warming_up"),
            ("9", "unknown"),
        ):
            values = {OID_PRINTER_STATUS: value}
            with (
                self.subTest(value=value),
                patch.object(self.client, "_get_oid", side_effect=values.get),
                patch.object(self.client, "_walk_oid", return_value={}),
            ):
                status = await self.client.get_device_info()
                coordinator = MagicMock(
                    data={"info": {}, "status": status, "is_online": True}
                )
                sensor = PrinterStatusSensor(coordinator, MagicMock())
                self.assertEqual(sensor.native_value, expected)
                self.assertIn(sensor.native_value, sensor.options)


if __name__ == "__main__":
    unittest.main()
