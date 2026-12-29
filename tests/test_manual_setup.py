"""Check which printers can be added by hand."""

import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from homeassistant.data_entry_flow import AbortFlow

from custom_components.snmp_printer import config_flow

HOST = "192.0.2.10"


class ManualSetupTest(unittest.IsolatedAsyncioTestCase):
    """Check which printers can be added by hand."""

    def setUp(self) -> None:
        """Create a flow with one configured printer."""
        patcher = patch.object(config_flow, "SNMPClient")
        self.client = patcher.start()
        self.addCleanup(patcher.stop)
        self.client.return_value.get_system_info = AsyncMock(return_value={})
        self.client.return_value.get_device_info = AsyncMock(
            return_value={"serial_number": "SERIAL1"}
        )
        entry = SimpleNamespace(
            entry_id="1", data={"host": HOST, "port": 161}, options={}
        )
        self.flow = config_flow.SNMPPrinterConfigFlow()
        self.flow.context = {"source": "user"}
        self.flow._async_current_entries = lambda include_ignore=None: [entry]

    async def test_configured_address_is_refused_without_a_request(self) -> None:
        """This also covers printers without a serial number."""
        with self.assertRaisesRegex(AbortFlow, "already_configured"):
            await self.flow.async_step_manual({"host": HOST})
        self.client.assert_not_called()

    async def test_known_serial_number_is_not_a_connection_error(self) -> None:
        """The reason must reach the user."""
        with (
            patch.object(self.flow, "async_set_unique_id"),
            patch.object(
                self.flow,
                "_abort_if_unique_id_configured",
                side_effect=AbortFlow("already_configured"),
            ),
            self.assertRaisesRegex(AbortFlow, "already_configured"),
        ):
            await self.flow.async_step_manual({"host": "192.0.2.11"})
        self.client.return_value.close.assert_called_once_with()

    async def test_other_printer_can_be_added_during_discovery(self) -> None:
        """A pending discovery of the same printer does not stop the setup."""
        for user_input in ({"host": "192.0.2.11"}, {"host": HOST, "port": 1161}):
            with (
                self.subTest(user_input=user_input),
                patch.object(self.flow, "async_set_unique_id") as set_unique_id,
                patch.object(self.flow, "_abort_if_unique_id_configured"),
                patch.object(self.flow, "async_create_entry") as create_entry,
            ):
                await self.flow.async_step_manual(user_input)
                set_unique_id.assert_awaited_once_with(
                    "SERIAL1", raise_on_progress=False
                )
                create_entry.assert_called_once()


if __name__ == "__main__":
    unittest.main()
