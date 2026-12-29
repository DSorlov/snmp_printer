"""Check how printers that are off or answer with errors are handled."""

import asyncio
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

from pyasn1.codec.ber import decoder, encoder
from pysnmp.proto import api
from pysnmp.proto.errind import oidNotIncreasing

from custom_components import snmp_printer
from custom_components.snmp_printer import config_flow, snmp_client

HOST = "192.0.2.10"
OID = "1.3.6.1.2.1.43.11.1.1.6"
GOOD = {"info": {"description": "Example"}, "supplies": [{"index": "1.1"}]}


class Printer(asyncio.DatagramProtocol):
    """Count SNMP requests and answer them with an error status, or not at all."""

    def __init__(self, error):
        self.error = error
        self.requests = 0

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.requests += 1
        if not self.error:
            return
        proto = api.PROTOCOL_MODULES[int(api.decodeMessageVersion(data))]
        request, _ = decoder.decode(data, asn1Spec=proto.Message())
        response = proto.apiMessage.get_response(request)
        pdu = proto.apiMessage.get_pdu(response)
        proto.apiPDU.set_error_status(pdu, self.error)
        proto.apiPDU.set_error_index(pdu, 1)
        self.transport.sendto(encoder.encode(response), addr)


class ClientTest(unittest.IsolatedAsyncioTestCase):
    """Use a real client against a local UDP socket."""

    async def client(self, error=None):
        loop = asyncio.get_running_loop()
        transport, self.printer = await loop.create_datagram_endpoint(
            lambda: Printer(error), local_addr=("127.0.0.1", 0)
        )
        self.addCleanup(transport.close)
        client = snmp_client.SNMPClient(
            "127.0.0.1",
            port=transport.get_extra_info("sockname")[1],
            timeout=0.2,
            retries=0,
            quiet=True,
        )
        self.addCleanup(client.close)
        return client

    async def test_silent_printer_gets_one_request(self):
        client = await self.client()
        with self.assertRaises(ConnectionError):
            await client.get_system_info()
        self.assertEqual(self.printer.requests, 1)

    async def test_error_status_is_an_answer(self):
        client = await self.client(error=5)  # genErr
        self.assertIsNone((await client.get_system_info())["description"])
        self.assertTrue(client.is_online)
        self.assertEqual(await client._walk_oid(OID), {})
        self.assertTrue(client.is_online)

    async def test_walk_out_of_order_keeps_values(self):
        async def walk(*args, **kwargs):
            yield None, 0, 0, ((f"{OID}.1.1", "Toner"),)
            yield oidNotIncreasing, 0, 0, ((f"{OID}.1.2", "Drum"),)

        client = await self.client()
        with patch.object(snmp_client, "bulk_walk_cmd", walk):
            result = await client._walk_oid(OID)
        self.assertEqual(result, {"1.1": "Toner", "1.2": "Drum"})
        self.assertTrue(client.is_online)

    async def test_unknown_host_name(self):
        client = snmp_client.SNMPClient("printer.invalid", quiet=True)
        self.addCleanup(client.close)
        with (
            patch.object(
                snmp_client.UdpTransportTarget,
                "create",
                side_effect=snmp_client.PySnmpError("unknown name"),
            ),
            self.assertRaises(ConnectionError),
        ):
            await client.get_system_info()


class PollTest(unittest.IsolatedAsyncioTestCase):
    """Run the update method of a config entry with a fake client."""

    async def poll(self, client, cache):
        """Set up the entry and return its update method and storage."""
        entry = MagicMock(data={"host": HOST}, options={})
        with (
            patch.object(snmp_printer, "SNMPClient", return_value=client),
            patch.object(snmp_printer, "Store") as store,
            patch.object(snmp_printer, "DataUpdateCoordinator") as coordinator,
        ):
            store.return_value.async_load = AsyncMock(return_value=cache)
            store.return_value.async_save = AsyncMock()
            refresh = AsyncMock(side_effect=snmp_printer.UpdateFailed)
            coordinator.return_value.async_config_entry_first_refresh = refresh
            with self.assertRaises(snmp_printer.UpdateFailed):
                await snmp_printer.async_setup_entry(MagicMock(data={}), entry)
        return coordinator.call_args.kwargs["update_method"], store.return_value

    def client(self):
        client = MagicMock(is_online=True)
        client.get_system_info = AsyncMock(return_value={"description": "New"})
        client.get_device_info = AsyncMock(return_value={})
        client.get_description = AsyncMock()
        client.get_supplies = AsyncMock(return_value=[])
        for name in (
            "cover_status",
            "input_trays",
            "display_text",
            "printer_errors",
            "alerts",
        ):
            setattr(client, f"get_{name}", AsyncMock(return_value=None))
        return client

    async def test_offline_uses_cache(self):
        client = self.client()
        client.get_system_info.side_effect = ConnectionError
        update, store = await self.poll(client, {"data": GOOD, "timestamp": "then"})
        self.assertFalse(client.quiet)
        self.assertEqual(
            await update(), {**GOOD, "is_online": False, "offline_since": "then"}
        )
        store.async_save.assert_not_called()

    async def test_offline_without_usable_cache(self):
        empty = {"data": {"info": {"description": None}, "supplies": []}}
        for cache in (None, empty):
            with self.subTest(cache=cache):
                client = self.client()
                client.get_system_info.side_effect = ConnectionError
                update, _ = await self.poll(client, cache)
                self.assertTrue(client.quiet)  # Home Assistant logs the retries
                with self.assertRaises(snmp_printer.UpdateFailed):
                    await update()

    async def test_switched_off_during_poll(self):
        client = self.client()
        client.is_online = False
        update, store = await self.poll(client, {"data": GOOD, "timestamp": "then"})
        self.assertEqual((await update())["supplies"], GOOD["supplies"])
        store.async_save.assert_not_called()

    async def test_single_unanswered_request_is_not_offline(self):
        client = self.client()
        client.is_online = False

        async def answer():
            client.is_online = True

        client.get_description.side_effect = answer
        update, _ = await self.poll(client, None)
        with patch.object(snmp_printer, "check_web_interface", AsyncMock()):
            self.assertTrue((await update())["is_online"])

    async def test_cache_is_refreshed(self):
        client = self.client()
        update, store = await self.poll(client, None)
        with patch.object(snmp_printer, "check_web_interface", AsyncMock()):
            self.assertTrue((await update())["is_online"])
        store.async_save.assert_awaited_once()
        client.get_system_info.side_effect = ConnectionError
        data = await update()
        self.assertEqual(data["info"]["description"], "New")
        self.assertFalse(data["is_online"])


class OptionsTest(unittest.IsolatedAsyncioTestCase):
    """Check the options dialog."""

    async def test_unreachable_printer_shows_error(self):
        client = MagicMock()
        client.get_system_info = AsyncMock(side_effect=ConnectionError)
        entry = MagicMock(data={"host": HOST}, options={})
        with (
            patch.object(config_flow, "SNMPClient", return_value=client),
            patch.object(
                config_flow.OptionsFlowHandler, "config_entry", entry, create=True
            ),
            self.assertLogs(config_flow._LOGGER, "ERROR"),
        ):
            flow = config_flow.OptionsFlowHandler(entry)
            result = await flow.async_step_init({"host": HOST, "snmp_version": "2c"})
        self.assertEqual(result["step_id"], "init")
        self.assertEqual(result["errors"], {"base": "cannot_connect"})


if __name__ == "__main__":
    unittest.main()
