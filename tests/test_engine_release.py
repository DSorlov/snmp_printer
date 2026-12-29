"""Check that every SNMP client releases its engine, socket and timer (issue #43)."""

import asyncio
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from pyasn1.codec.ber import decoder, encoder
from pysnmp.proto import api

from custom_components import snmp_printer
from custom_components.snmp_printer import snmp_client
from custom_components.snmp_printer.const import OID_SYSTEM_DESCRIPTION

try:
    from custom_components.snmp_printer import config_flow
except ImportError:  # Home Assistant is too old for this Python version
    config_flow = None

HOST = "192.0.2.10"


class Printer(asyncio.DatagramProtocol):
    """Answer every SNMP request with a fixed string, or stay silent."""

    def __init__(self, silent):
        self.silent = silent
        self.requested = asyncio.Event()

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        self.requested.set()
        if self.silent:
            return
        proto = api.PROTOCOL_MODULES[int(api.decodeMessageVersion(data))]
        request, _ = decoder.decode(data, asn1Spec=proto.Message())
        response = proto.apiMessage.get_response(request)
        oids = proto.apiPDU.get_varbinds(proto.apiMessage.get_pdu(request))
        proto.apiPDU.set_varbinds(
            proto.apiMessage.get_pdu(response),
            [(oid, proto.OctetString("printer")) for oid, _ in oids],
        )
        self.transport.sendto(encoder.encode(response), addr)


class ClientCloseTest(unittest.IsolatedAsyncioTestCase):
    """Use real pysnmp engines against a local UDP socket."""

    async def client(self, silent=False):
        (
            transport,
            self.printer,
        ) = await asyncio.get_running_loop().create_datagram_endpoint(
            lambda: Printer(silent), local_addr=("127.0.0.1", 0)
        )
        self.addCleanup(transport.close)
        self.tasks = asyncio.all_tasks()
        return snmp_client.SNMPClient(
            "127.0.0.1",
            port=transport.get_extra_info("sockname")[1],
            timeout=0.3,
            retries=0,
            quiet=True,
        )

    async def assert_released(self, client):
        for _ in range(5):  # Let cancelled tasks finish
            await asyncio.sleep(0)
        self.assertIsNone(client._engine)
        self.assertEqual(asyncio.all_tasks() - self.tasks, set())

    async def test_released_after_answer(self):
        client = await self.client()
        self.assertEqual(await client.get_description(), "printer")
        client.close()
        client.close()
        await self.assert_released(client)

    async def test_released_after_timeout(self):
        client = await self.client(silent=True)
        self.assertIsNone(await client.get_description())
        client.close()
        await self.assert_released(client)

    async def test_running_request_finishes_before_release(self):
        client = await self.client(silent=True)
        request = asyncio.create_task(client.get_description())
        await self.printer.requested.wait()
        client.close()
        self.assertIsNone(await asyncio.wait_for(request, 5))
        await self.assert_released(client)

    async def test_cancelled_request_releases_closed_client(self):
        client = await self.client(silent=True)
        request = asyncio.create_task(client.get_description())
        await self.printer.requested.wait()
        client.close()
        request.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await request
        await self.assert_released(client)

    async def test_closed_client_refuses_requests(self):
        client = await self.client()
        client.close()
        for request in (
            client._get_oid(OID_SYSTEM_DESCRIPTION),
            client._walk_oid(OID_SYSTEM_DESCRIPTION),
            client._set_oid(OID_SYSTEM_DESCRIPTION, "text"),
        ):
            with self.assertRaises(RuntimeError):
                await request
        await self.assert_released(client)


class SetupTest(unittest.IsolatedAsyncioTestCase):
    """Check that the config entry owns the polling client."""

    async def test_client_closed_on_unload(self):
        entry = MagicMock(data={"host": HOST}, options={})
        with (
            patch.object(snmp_printer, "SNMPClient") as client,
            patch.object(snmp_printer, "Store") as store,
        ):
            store.return_value.async_load = AsyncMock(side_effect=OSError)
            with self.assertRaises(OSError):
                await snmp_printer.async_setup_entry(MagicMock(data={}), entry)
        entry.async_on_unload.assert_called_once_with(client.return_value.close)


@unittest.skipIf(config_flow is None, "config flow needs a newer Home Assistant")
class ConfigFlowTest(unittest.IsolatedAsyncioTestCase):
    """Check that all flow steps close the clients they create."""

    def setUp(self):
        self.clients = []
        patcher = patch.object(config_flow, "SNMPClient", self.create_client)
        patcher.start()
        self.addCleanup(patcher.stop)
        config_flow.SNMPPrinterConfigFlow._discovered_hosts.clear()
        self.flow = config_flow.SNMPPrinterConfigFlow()
        self.flow._async_current_entries = lambda include_ignore=None: []
        self.info = {}
        self.error = None

    def create_client(self, **kwargs):
        client = MagicMock()
        for name in ("get_description", "get_system_info", "get_device_info"):
            setattr(
                client,
                name,
                AsyncMock(return_value=dict(self.info), side_effect=self.error),
            )
        self.clients.append(client)
        return client

    def assert_closed(self, count):
        self.assertEqual(len(self.clients), count)
        for client in self.clients:
            client.close.assert_called_once_with()

    async def test_zeroconf_closes_client_of_each_version(self):
        for self.error in (None, OSError("unreachable")):
            with self.subTest(error=self.error):
                self.clients.clear()
                result = await self.flow.async_step_zeroconf(SimpleNamespace(host=HOST))
                self.assertEqual(result["reason"], "not_printer")
                self.assert_closed(2)

    async def test_scan(self):
        hosts = [HOST, "192.0.2.11"]
        for self.info, self.error, found in (
            ({}, None, 0),
            ({"description": "Example"}, None, 2),
            ({}, OSError("unreachable"), 0),
        ):
            with self.subTest(info=self.info, error=self.error):
                self.clients.clear()
                results = await self.flow._scan_hosts(hosts, "2c", "public", 161)
                self.assertEqual(len(results), found)
                self.assert_closed(2)

    async def test_manual(self):
        self.error = OSError("unreachable")
        with self.assertLogs(config_flow._LOGGER, "ERROR"):
            result = await self.flow.async_step_manual({"host": HOST})
        self.assertEqual(result["errors"], {"base": "cannot_connect"})
        self.assert_closed(1)

    async def test_options(self):
        with patch.object(
            config_flow.OptionsFlowHandler, "config_entry", MagicMock(), create=True
        ):
            flow = config_flow.OptionsFlowHandler(MagicMock())
            flow.hass = MagicMock()
            flow._data = {"host": HOST, "snmp_version": "2c"}
            await flow.async_step_complete()
        self.assert_closed(1)


if __name__ == "__main__":
    unittest.main()
