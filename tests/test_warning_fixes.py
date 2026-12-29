"""Exercise real PySNMP against a local UDP agent and isolated HA flow code."""

import ast
import asyncio
import builtins
import importlib
import logging
import os
import sys
import threading
import unittest
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1] / "custom_components/snmp_printer"
pkg = ModuleType("printer_patch")
pkg.__path__ = [str(ROOT)]
sys.modules[pkg.__name__] = pkg
client_module = importlib.import_module("printer_patch.snmp_client")
SNMPClient = client_module.SNMPClient
from pyasn1.codec.ber import decoder, encoder
from pysnmp.hlapi.v3arch.asyncio import ObjectIdentity, ObjectType
from pysnmp.hlapi.varbinds import CommandGeneratorVarBinds
from pysnmp.proto import api
from pysnmp.proto.rfc1905 import endOfMibView


class Agent(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, address):
        proto = api.PROTOCOL_MODULES[int(api.decodeMessageVersion(data))]
        request, _ = decoder.decode(data, asn1Spec=proto.Message())
        response = proto.apiMessage.get_response(request)
        req_pdu = proto.apiMessage.get_pdu(request)
        rsp_pdu = proto.apiMessage.get_pdu(response)
        walking = (
            req_pdu.isSameTypeWith(proto.GetBulkRequestPDU())
            if hasattr(proto, "GetBulkRequestPDU")
            else False
        )
        values = [
            (oid, endOfMibView if walking else proto.OctetString("printer"))
            for oid, _ in proto.apiPDU.get_varbinds(req_pdu)
        ]
        proto.apiPDU.set_varbinds(rsp_pdu, values)
        self.transport.sendto(encoder.encode(response), address)


class SnmpTests(unittest.IsolatedAsyncioTestCase):
    loop_factory = asyncio.SelectorEventLoop

    async def asyncSetUp(self):
        self.clients = []
        self.server, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            Agent, local_addr=("127.0.0.1", 0)
        )

    async def asyncTearDown(self):
        for client in self.clients:
            if client._engine:
                client._engine.close_dispatcher()
        self.server.close()
        await asyncio.sleep(0)

    def client(self, version="2c"):
        obj = SNMPClient(
            "127.0.0.1",
            port=self.server.get_extra_info("sockname")[1],
            snmp_version=version,
            timeout=0.1,
            retries=0,
        )
        self.clients.append(obj)
        return obj

    async def test_real_request_reply_and_walk_no_event_loop_file_io(self):
        main_thread = threading.get_ident()
        blocked = []

        def guarded(original):
            def wrapper(*args, **kwargs):
                if threading.get_ident() == main_thread:
                    blocked.append(str(args[0]))
                    raise AssertionError("Blocking filesystem I/O on event loop")
                return original(*args, **kwargs)

            return wrapper

        with patch.object(builtins, "open", guarded(builtins.open)), patch.object(
            os, "listdir", guarded(os.listdir)
        ):
            for version in ("1", "2c"):
                client = self.client(version)
                self.assertEqual(
                    await client._get_oid(client_module.OID_SYSTEM_DESCRIPTION),
                    "printer",
                )
                # All numeric printer OIDs must resolve without lazy disk reads.
                for name, value in vars(client_module).items():
                    if name.startswith("OID_") and isinstance(value, str):
                        CommandGeneratorVarBinds().make_varbinds(
                            client._engine.cache, (ObjectType(ObjectIdentity(value)),)
                        )
                if version == "2c":
                    self.assertEqual(
                        await client._walk_oid(client_module.OID_INPUT_DESCRIPTION), {}
                    )
                self.assertEqual(client._connection_state, "online")
        self.assertEqual(blocked, [])

    async def test_concurrent_initialization_uses_one_engine_and_transport(self):
        client = self.client()
        with patch.object(
            client, "_create_engine", wraps=client._create_engine
        ) as create:
            await asyncio.gather(*(client._ensure_transport() for _ in range(8)))
        self.assertEqual(create.call_count, 1)

    async def test_initialization_failure_can_retry(self):
        client = self.client()
        with patch.object(client, "_create_engine", side_effect=OSError("read failed")):
            with self.assertRaises(OSError):
                await client._ensure_transport()
        self.assertIsNone(client._engine)
        self.assertEqual(
            await client._get_oid(client_module.OID_SYSTEM_DESCRIPTION), "printer"
        )


class AbortFlow(Exception):
    pass


tree = ast.parse((ROOT / "config_flow.py").read_text(encoding="utf-8"))
method = next(
    n
    for n in ast.walk(tree)
    if isinstance(n, ast.AsyncFunctionDef) and n.name == "async_step_zeroconf"
)
environment = dict(
    AbortFlow=AbortFlow,
    FlowResult=dict,
    ZeroconfServiceInfo=object,
    CONF_HOST="host",
    DEFAULT_PORT=161,
    DEFAULT_COMMUNITY="public",
    _LOGGER=logging.getLogger("discovery_test"),
    _extract_model=lambda info: "Canon",
    _extract_manufacturer=lambda text: "Canon",
)
exec(
    compile(
        ast.fix_missing_locations(ast.Module(body=[method], type_ignores=[])),
        "config_flow.py",
        "exec",
    ),
    environment,
)


class Flow:
    _discovered_hosts = set()
    async_step_zeroconf = environment["async_step_zeroconf"]

    def __init__(self, entries=(), existing_id=None):
        self.entries = entries
        self.context = {}
        self.existing_id = existing_id
        self.updates = None

    def _async_current_entries(self):
        return self.entries

    def async_abort(self, reason):
        return {"type": "abort", "reason": reason}

    async def async_set_unique_id(self, value):
        self.uid = value

    def _abort_if_unique_id_configured(self, updates):
        self.updates = updates
        if self.existing_id == self.uid:
            raise AbortFlow("already_configured")

    async def async_step_zeroconf_confirm(self):
        return {"type": "form"}


class Probe:
    def __init__(self, **kwargs):
        pass

    async def get_system_info(self):
        return {"description": "Canon", "name": "Printer"}

    async def get_device_info(self):
        return {"serial_number": "TESTSERIAL001"}

    def close(self):
        pass


environment["SNMPPrinterConfigFlow"] = Flow
environment["SNMPClient"] = Probe


class DiscoveryTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        Flow._discovered_hosts.clear()

    async def test_known_address_no_snmp_probe(self):
        flow = Flow([SimpleNamespace(data={"host": "192.0.2.1"}, options={})])
        with patch.dict(
            environment, SNMPClient=lambda **kwargs: self.fail("Unnecessary SNMP probe")
        ):
            self.assertEqual(
                await flow.async_step_zeroconf(SimpleNamespace(host="192.0.2.1")),
                {"type": "abort", "reason": "already_configured"},
            )

    async def test_unknown_address_new_printer_still_discovered(self):
        flow = Flow()
        self.assertEqual(
            await flow.async_step_zeroconf(SimpleNamespace(host="192.0.2.2")),
            {"type": "form"},
        )
        self.assertEqual(flow.uid, "TESTSERIAL001")

    async def test_ip_change_updates_host_without_false_error_log(self):
        flow = Flow(
            [SimpleNamespace(data={"host": "192.0.2.1"}, options={})],
            existing_id="TESTSERIAL001",
        )
        with patch.object(environment["_LOGGER"], "error") as error:
            with self.assertRaises(AbortFlow):
                await flow.async_step_zeroconf(SimpleNamespace(host="192.0.2.2"))
        self.assertEqual(flow.updates, {"host": "192.0.2.2"})
        error.assert_not_called()

    async def test_real_discovery_processing_error_is_reported(self):
        flow = Flow()
        with patch.dict(environment, _extract_model=lambda info: 1 / 0), patch.object(
            environment["_LOGGER"], "error"
        ) as error:
            result = await flow.async_step_zeroconf(SimpleNamespace(host="192.0.2.3"))
        self.assertEqual(result["reason"], "not_printer")
        error.assert_called_once()
        self.assertNotIn("192.0.2.3", Flow._discovered_hosts)


@dataclass(frozen=True)
class DeviceInfo:
    identifiers: set
    name: str | None = None
    manufacturer: str | None = None
    model: str | None = None
    configuration_url: str | None = None
    serial_number: str | None = None


sensor_tree = ast.parse((ROOT / "sensor.py").read_text(encoding="utf-8"))
info_method = next(
    n
    for n in ast.walk(sensor_tree)
    if isinstance(n, ast.FunctionDef) and n.name == "device_info"
)
uid_methods = [
    n
    for n in ast.walk(sensor_tree)
    if isinstance(n, ast.FunctionDef) and n.name == "_get_printer_unique_id"
]
info_method.decorator_list = []
sensor_env = dict(
    DeviceInfo=DeviceInfo,
    DOMAIN="snmp_printer",
    CONF_HOST="host",
    Any=object,
    DataUpdateCoordinator=object,
    ConfigEntry=object,
)
exec(
    compile(
        ast.fix_missing_locations(
            ast.Module(body=[*uid_methods, info_method], type_ignores=[])
        ),
        "sensor.py",
        "exec",
    ),
    sensor_env,
)


class DeviceInfoTests(unittest.TestCase):
    def sensor(self, data):
        return SimpleNamespace(
            coordinator=SimpleNamespace(data=data),
            _entry=SimpleNamespace(
                unique_id="TESTSERIAL001", data={"host": "192.0.2.76"}
            ),
        )

    def test_device_info_dataclass_preserves_identity_and_web_url(self):
        result = sensor_env["device_info"](
            self.sensor(
                {
                    "info": {
                        "serial_number": "TESTSERIAL001",
                        "description": "Canon TS700",
                    },
                    "web_interface_available": True,
                }
            )
        )
        self.assertEqual(result.identifiers, {("snmp_printer", "TESTSERIAL001")})
        self.assertEqual(result.serial_number, "TESTSERIAL001")
        self.assertEqual(result.configuration_url, "http://192.0.2.76")
        self.assertEqual(result.manufacturer, "Canon")

    def test_no_web_interface_omits_configuration_url(self):
        result = sensor_env["device_info"](
            self.sensor({"info": {"serial_number": "TESTSERIAL001"}})
        )
        self.assertEqual(result.identifiers, {("snmp_printer", "TESTSERIAL001")})
        self.assertIsNone(result.configuration_url)


if __name__ == "__main__":
    unittest.main(verbosity=2)
