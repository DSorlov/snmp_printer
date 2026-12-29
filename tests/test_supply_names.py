"""Check that supplies of one printer have different names."""

import json
import unittest
from pathlib import Path
from unittest.mock import MagicMock

from custom_components.snmp_printer import sensor

INTEGRATION = Path(sensor.__file__).parent


def supply_names(*supplies: tuple[str, str, str]) -> list[str]:
    """Return translation keys or names for (type, color, description)."""
    data = [
        {"index": str(index), "type": kind, "color": color, "description": text}
        for index, (kind, color, text) in enumerate(supplies)
    ]
    coordinator = MagicMock(data={"supplies": data})
    entities = [
        sensor.PrinterSupplySensor(coordinator, MagicMock(), supply) for supply in data
    ]
    return [
        getattr(entity, "_attr_translation_key", None) or entity._attr_name
        for entity in entities
    ]


class SupplyNamesTest(unittest.TestCase):
    """Create sensors for typical sets of supplies."""

    def test_names(self) -> None:
        """Names must be unique, translated ones are preferred."""
        for supplies, expected in (
            (
                [("toner", "Cyan", "C1"), ("opc", "Cyan", "C2")],
                ["toner_cyan", "drum_cyan"],
            ),
            ([("tonerCartridge", "Black", "B1")], ["toner_black"]),
            ([("toner", "Black", "B1"), ("toner", "Black", "B2")], ["B1", "B2"]),
            (
                [("ink", "Cyan", "C1"), ("inkCartridge", "Photo", "P1")],
                ["cyan", "photo"],
            ),
            ([("ink", "Cyan", "Cyan"), ("ink", "Cyan", "LC")], ["Cyan", "LC"]),
            (
                [("toner", "Cyan", "C1"), ("developer", "Cyan", "Cyan developer")],
                ["toner_cyan", "Cyan developer"],
            ),
            ([("toner", "Gray", "Gray toner")], ["Gray toner"]),
            ([("opc", "Unknown", "Drum unit")], ["Drum unit"]),
            (
                [
                    ("transferUnit", "Unknown", "Belt"),
                    ("fuser", "Unknown", "Fuser"),
                    ("wasteToner", "Unknown", "Waste"),
                ],
                ["transfer_unit", "fuser", "waste_toner"],
            ),
            ([("fuser", "Unknown", "F1"), ("fuser", "Unknown", "F2")], ["F1", "F2"]),
        ):
            with self.subTest(supplies=supplies):
                self.assertEqual(supply_names(*supplies), expected)

    def test_keys_are_translated(self) -> None:
        """A missing translation would leave the sensor without a name."""
        keys = set(sensor._SINGLE_SUPPLIES.values()) | {
            f"{part}_{color}"
            for part in sensor._COLORED_SUPPLIES.values()
            for color in sensor._COLORED_SUPPLY_COLORS
        }
        for path in (
            INTEGRATION / "strings.json",
            *(INTEGRATION / "translations").glob("*.json"),
        ):
            with self.subTest(path=path.name):
                names = json.loads(path.read_text(encoding="utf-8"))["entity"]["sensor"]
                self.assertLessEqual(keys, names.keys())
                translated = [names[key]["name"] for key in keys]
                self.assertEqual(len(set(translated)), len(translated))


if __name__ == "__main__":
    unittest.main()
