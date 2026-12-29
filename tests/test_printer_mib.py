"""Check that the Printer MIB columns are read as defined in RFC 3805."""

import unittest
from unittest.mock import patch

from custom_components.snmp_printer.snmp_client import SNMPClient

SUPPLIES = "1.3.6.1.2.1.43.11.1.1"
COVER_STATUS = "1.3.6.1.2.1.43.6.1.1.3"


class PrinterMibTest(unittest.IsolatedAsyncioTestCase):
    """Run the client against fixed SNMP tables."""

    def setUp(self):
        self.client = SNMPClient("192.0.2.10")

    def walk(self, tables):
        return patch.object(
            self.client, "_walk_oid", side_effect=lambda oid: tables.get(oid, {})
        )

    async def test_supply_type_and_class(self):
        tables = {
            f"{SUPPLIES}.6.1": {"1": "Black Toner", "2": "Drum", "3": "Waste Box"},
            f"{SUPPLIES}.4.1": {"1": "3", "2": "3", "3": "4"},
            f"{SUPPLIES}.5.1": {"1": "3", "2": "9", "3": "4"},
        }
        with self.walk(tables):
            supplies = await self.client.get_supplies()
        self.assertEqual(
            [(supply["type"], supply["class"]) for supply in supplies],
            [("toner", "consumed"), ("opc", "consumed"), ("wasteToner", "filled")],
        )

    async def test_supply_level(self):
        for level, expected in (("50", 25), ("0", 0), ("-2", None), ("-3", None)):
            tables = {
                f"{SUPPLIES}.6.1": {"1": "Black Toner"},
                f"{SUPPLIES}.8.1": {"1": "200"},
                f"{SUPPLIES}.9.1": {"1": level},
            }
            with self.subTest(level=level), self.walk(tables):
                supplies = await self.client.get_supplies()
                self.assertEqual(supplies[0]["percentage"], expected)

    async def test_oki_units_count_up(self):
        for name, kind, supply_class, level, expected in (
            ("Fuser Unit OKI DATA CORP", "15", "1", "15000", 75),
            ("Belt Unit OKI DATA CORP", "20", "1", "0", 100),
            ("Belt Unit OKI DATA CORP", "20", "1", "70000", 0),
            ("Belt Unit OKI DATA CORP", "20", "1", "-2", None),
            ("Fuser Unit OKI DATA CORP", "15", "3", "15000", 25),
            ("Image Drum Unit OKI DATA CORP", "9", "3", "15000", 25),
            ("Fuser Unit", "15", "1", "15000", 25),
        ):
            tables = {
                f"{SUPPLIES}.6.1": {"1": name},
                f"{SUPPLIES}.5.1": {"1": kind},
                f"{SUPPLIES}.4.1": {"1": supply_class},
                f"{SUPPLIES}.8.1": {"1": "60000"},
                f"{SUPPLIES}.9.1": {"1": level},
            }
            with (
                self.subTest(name=name, supply_class=supply_class, level=level),
                self.walk(tables),
            ):
                supplies = await self.client.get_supplies()
                self.assertEqual(supplies[0]["percentage"], expected)

    async def test_oki_unit_with_unknown_capacity(self):
        tables = {
            f"{SUPPLIES}.6.1": {"1": "Fuser Unit OKI DATA CORP"},
            f"{SUPPLIES}.5.1": {"1": "15"},
            f"{SUPPLIES}.4.1": {"1": "1"},
            f"{SUPPLIES}.8.1": {"1": "-2"},
            f"{SUPPLIES}.9.1": {"1": "15000"},
        }
        with self.walk(tables):
            supplies = await self.client.get_supplies()
        self.assertEqual(supplies[0]["level"], 15000)
        self.assertIsNone(supplies[0]["percentage"])

    async def test_cover_status(self):
        for covers, expected in (
            ({}, "unknown"),
            ({"1.1": "1"}, "unknown"),
            ({"1.1": "4"}, "closed"),
            ({"1.1": "4", "1.2": "3"}, "open"),
            ({"1.1": "4", "1.2": "5"}, "interlock_open"),
            ({"1.1": "6"}, "interlock_closed"),
        ):
            with self.subTest(covers=covers), self.walk({COVER_STATUS: covers}):
                self.assertEqual(await self.client.get_cover_status(), expected)

    async def test_supply_colors(self):
        for description, expected in (
            ("Cyan Ink", "Cyan"),
            ("Light Cyan Ink", "Light Cyan"),
            ("LightCyan Ink", "Light Cyan"),
            ("Magenta Ink", "Magenta"),
            ("Light Magenta Ink", "Light Magenta"),
            ("LightMagenta Ink", "Light Magenta"),
            ("Yellow Ink", "Yellow"),
        ):
            with (
                self.subTest(description=description),
                self.walk({f"{SUPPLIES}.6.1": {"1": description}}),
            ):
                supplies = await self.client.get_supplies()
                self.assertEqual(supplies[0]["color"], expected)


if __name__ == "__main__":
    unittest.main()
