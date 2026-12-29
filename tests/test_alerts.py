"""Check the alerts sensor and the Printer MIB alert table."""

import unittest
from unittest.mock import MagicMock, patch

from custom_components.snmp_printer.sensor import PrinterErrorSensor
from custom_components.snmp_printer.snmp_client import SNMPClient

ALERTS = "1.3.6.1.2.1.43.18.1.1"


class AlertTableTest(unittest.IsolatedAsyncioTestCase):
    """Run the client against fixed SNMP tables."""

    async def alerts(self, *rows):
        """Return the alerts for rows of (severity, code, description)."""
        tables = {
            f"{ALERTS}.{column}": {
                f"1.{index}": row[position]
                for index, row in enumerate(rows)
                if row[position] is not None
            }
            for position, column in enumerate((2, 7, 8))
        }
        client = SNMPClient("192.0.2.10")
        with patch.object(client, "_walk_oid", side_effect=tables.get):
            return await client.get_alerts()

    async def test_order_does_not_depend_on_the_table(self):
        rows = [
            ("1", "35", "Power save"),
            ("4", "1104", "Toner Low for Black"),
            ("4", "1101", "Toner Out for Yellow"),
            ("4", "1101", "Toner Out for Cyan"),
            ("3", "8", "Paper Jam"),
        ]
        expected = [
            ("critical", 8, "Paper Jam"),
            ("warning", 1101, "Toner Out for Cyan"),
            ("warning", 1101, "Toner Out for Yellow"),
            ("warning", 1104, "Toner Low for Black"),
            ("other", 35, "Power save"),
        ]
        for table in (rows, rows[::-1]):
            alerts = await self.alerts(*table)
            self.assertEqual([tuple(alert.values()) for alert in alerts], expected)

    async def test_empty_table(self):
        self.assertEqual(await self.alerts(), [])

    async def test_description(self):
        for text, expected in (
            ("Tür offen".encode().decode("latin-1"), "Tür offen"),
            ("Tür offen", "Tür offen"),  # The printer sent Latin-1
            ("Cover open\0", "Cover open"),
            ("", "Alert 3"),
            (None, "Alert 3"),
        ):
            with self.subTest(text=text):
                alerts = await self.alerts(("3", "3", text))
                self.assertEqual(alerts[0]["description"], expected)

    async def test_invalid_code(self):
        for code in (None, "", "text"):
            with self.subTest(code=code):
                alerts = await self.alerts(("4", code, None))
                self.assertEqual(alerts[0]["code"], 2)


class AlertSensorTest(unittest.TestCase):
    """Check state and attributes."""

    def test_state(self):
        jam = {"severity": "critical", "code": 8, "description": "Paper Jam"}
        info = {"severity": "other", "code": 35, "description": "Power save"}
        long = {"severity": "warning", "code": 2, "description": "x" * 300}
        for data, state, count in (
            ({"alerts": [jam, info]}, "Paper Jam", 2),
            ({"alerts": [info]}, "none", 1),
            ({"alerts": [long]}, "x" * 255, 1),
            ({"alerts": [], "errors": "3"}, "none", 0),  # Only a counter
            ({"errors": None}, "none", 0),  # Saved by an older version
        ):
            with self.subTest(data=data):
                coordinator = MagicMock(data={"info": {}, **data})
                sensor = PrinterErrorSensor(coordinator, MagicMock())
                self.assertEqual(sensor.native_value, state)
                self.assertEqual(sensor.extra_state_attributes["count"], count)

    def test_offline(self):
        data = {"info": {}, "is_online": False, "offline_since": "then"}
        sensor = PrinterErrorSensor(MagicMock(data=data), MagicMock())
        self.assertTrue(sensor.extra_state_attributes["using_cached_data"])
        self.assertEqual(sensor.extra_state_attributes["last_updated"], "then")


if __name__ == "__main__":
    unittest.main()
