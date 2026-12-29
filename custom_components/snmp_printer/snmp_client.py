"""SNMP client for printer communication."""

from __future__ import annotations

import asyncio
import functools
import logging
import re
import time
from collections.abc import Awaitable, Callable
from typing import Any

from pysnmp.error import PySnmpError
from pysnmp.hlapi.v3arch.asyncio import (
    CommunityData,
    ContextData,
    ObjectIdentity,
    ObjectType,
    SnmpEngine,
    UdpTransportTarget,
    UsmUserData,
    bulk_walk_cmd,
    get_cmd,
    set_cmd,
    usmAesCfb128Protocol,
    usmDESPrivProtocol,
    usmHMACMD5AuthProtocol,
    usmHMACSHAAuthProtocol,
)
from pysnmp.hlapi.varbinds import CommandGeneratorVarBinds
from pysnmp.proto.errind import OidNotIncreasing
from pysnmp.proto.rfc1902 import OctetString

from .const import (
    ALERT_SEVERITY,
    ALERT_SEVERITY_ORDER,
    DEFAULT_ERROR_LOG_INTERVAL,
    OID_ALERT_CODE,
    OID_ALERT_DESCRIPTION,
    OID_ALERT_SEVERITY,
    OID_COVER_DESCRIPTION,
    OID_COVER_STATUS,
    OID_DEVICE_DESCRIPTION,
    OID_DEVICE_ERRORS,
    OID_DEVICE_STATE,
    OID_DISPLAY_BUFFER,
    OID_HARDWARE_ADDRESS,
    OID_INPUT_CURRENT_LEVEL,
    OID_INPUT_DESCRIPTION,
    OID_INPUT_MAX_CAPACITY,
    OID_MARKER_SUPPLIES_CLASS,
    OID_MARKER_SUPPLIES_DESCRIPTION,
    OID_MARKER_SUPPLIES_LEVEL,
    OID_MARKER_SUPPLIES_MAX_CAPACITY,
    OID_MARKER_SUPPLIES_TYPE,
    OID_MEMORY_SIZE,
    OID_PAGE_COUNT,
    OID_PRINTER_ERRORS,
    OID_PRINTER_STATUS,
    OID_SERIAL_NUMBER,
    OID_SYSTEM_CONTACT,
    OID_SYSTEM_DESCRIPTION,
    OID_SYSTEM_LOCATION,
    OID_SYSTEM_NAME,
    OID_SYSTEM_UPTIME,
    PRINTER_STATUS,
    SUPPLY_CLASS,
    SUPPLY_TYPE,
)

_LOGGER = logging.getLogger(__name__)


def _uses_engine(func: Callable[..., Awaitable[Any]]) -> Callable[..., Awaitable[Any]]:
    """Keep the SNMP engine alive until the decorated request has finished."""

    @functools.wraps(func)
    async def wrapper(self: SNMPClient, *args: Any) -> Any:
        if self._closed:
            raise RuntimeError("SNMP client is closed")
        self._active_requests += 1
        try:
            return await func(self, *args)
        finally:
            self._active_requests -= 1
            if self._closed:
                self._release_engine()

    return wrapper


class SNMPClient:
    """SNMP client for printer communication."""

    def __init__(
        self,
        host: str,
        port: int = 161,
        snmp_version: str = "2c",
        community: str = "public",
        username: str | None = None,
        auth_protocol: str | None = None,
        auth_key: str | None = None,
        priv_protocol: str | None = None,
        priv_key: str | None = None,
        timeout: float = 1.0,
        retries: int = 3,
        quiet: bool = False,
    ):
        """Initialize the SNMP client.

        Args:
            timeout: Timeout in seconds for each SNMP request (default 1.0)
            retries: Number of retries for failed requests (default 3)
            quiet: When True, connection errors are logged at debug level only.
                Used for network scans where most hosts are expected to be
                unreachable (issue #12).
        """
        self.host = host
        self.port = port
        self.snmp_version = snmp_version
        self.community = community
        self.username = username
        self.auth_protocol = auth_protocol
        self.auth_key = auth_key
        self.priv_protocol = priv_protocol
        self.priv_key = priv_key
        self.timeout = timeout
        self.retries = retries
        self.quiet = quiet

        self._engine = None  # Will be created on first use
        self._transport = None  # Will be created async
        self._active_requests = 0
        self._closed = False
        self._init_lock = asyncio.Lock()
        self._auth_data = self._get_auth_data()

        # Connection state tracking for better error logging
        self._connection_state = "unknown"  # unknown, online, offline
        self._last_error_log_time = 0
        self._consecutive_failures = 0

    def _create_engine(self):
        """Prepare both lazy MIB builders in the executor, before network I/O."""
        engine = SnmpEngine()
        # Engine construction alone does not load the modules used when a
        # command is configured or a reply is received (PySNMP 7.1.27).
        engine.get_mib_builder().load_modules(
            "PYSNMP-SOURCE-MIB",
            "SNMPv2-TM",
            "TRANSPORT-ADDRESS-MIB",
            "__SNMPv2-MIB",
            "__SNMP-MPD-MIB",
            "__SNMP-TARGET-MIB",
            "__SNMP-USER-BASED-SM-MIB",
            "__SNMP-VIEW-BASED-ACM-MIB",
            "__PYSNMP-USM-MIB",
        )
        # The high-level API keeps a separate MIB view in engine.cache.
        # Resolve one numeric OID here to initialize it off the event loop.
        CommandGeneratorVarBinds().make_varbinds(
            engine.cache, (ObjectType(ObjectIdentity(OID_SYSTEM_DESCRIPTION)),)
        )
        return engine

    def close(self) -> None:
        """Release the SNMP engine, its socket and its timer task.

        The client cannot be used afterwards. Requests that are still running
        finish first, because closing the engine also stops their timeout.
        """
        self._closed = True
        self._release_engine()

    def _release_engine(self) -> None:
        """Close the engine unless a request still needs it."""
        if self._active_requests or self._engine is None:
            return
        self._engine.close_dispatcher()
        self._engine = None
        self._transport = None

    def _handle_snmp_error(self, error_message: str) -> None:
        """Handle SNMP errors with intelligent logging to reduce spam."""
        current_time = time.time()
        self._consecutive_failures += 1

        # Used where unreachable hosts are expected or reported elsewhere
        if self.quiet:
            self._connection_state = "offline"
            _LOGGER.debug("Printer %s: %s", self.host, error_message)
            return

        # Determine if we should log this error
        should_log_error = False
        log_level = logging.ERROR

        if self._connection_state == "unknown" or self._connection_state == "online":
            # First error or was previously online - log as error
            should_log_error = True
            self._connection_state = "offline"
            self._last_error_log_time = current_time
        elif self._connection_state == "offline":
            # Already offline - check if enough time has passed for another log
            time_since_last_log = current_time - self._last_error_log_time
            if time_since_last_log >= DEFAULT_ERROR_LOG_INTERVAL:
                should_log_error = True
                log_level = logging.WARNING  # Reduce severity for ongoing issues
                self._last_error_log_time = current_time

        if should_log_error:
            if self._consecutive_failures == 1:
                _LOGGER.error(
                    "Printer %s: %s (switching to cached data if available)",
                    self.host,
                    error_message,
                )
            else:
                _LOGGER.warning(
                    "Printer %s still offline: %s (attempt %d, using cached data)",
                    self.host,
                    error_message,
                    self._consecutive_failures,
                )
        else:
            # Still log at debug level for troubleshooting
            _LOGGER.debug(
                "Printer %s offline: %s (suppressed, attempt %d)",
                self.host,
                error_message,
                self._consecutive_failures,
            )

    @property
    def is_online(self) -> bool:
        """Return True if the printer answered the last request."""
        return self._connection_state == "online"

    def _mark_connection_success(self) -> None:
        """Mark a successful connection to reset error tracking."""
        if self._connection_state == "offline":
            _LOGGER.info(
                "Printer %s is back online after %d failed attempts",
                self.host,
                self._consecutive_failures,
            )
        self._connection_state = "online"
        self._consecutive_failures = 0

    async def _ensure_transport(self):
        """Ensure transport and engine are created (async operation)."""
        async with self._init_lock:
            if self._engine is None:
                loop = asyncio.get_running_loop()
                self._engine = await loop.run_in_executor(None, self._create_engine)
            if self._transport is None:
                try:
                    self._transport = await UdpTransportTarget.create(
                        (self.host, self.port),
                        timeout=self.timeout,
                        retries=self.retries,
                    )
                except PySnmpError as err:  # For example an unknown host name
                    self._handle_snmp_error(str(err))
                    raise ConnectionError(str(err)) from err

    def _get_auth_data(self):
        """Get authentication data based on SNMP version."""
        if self.snmp_version == "3":
            auth_proto = None
            if self.auth_protocol == "MD5":
                auth_proto = usmHMACMD5AuthProtocol
            elif self.auth_protocol == "SHA":
                auth_proto = usmHMACSHAAuthProtocol

            priv_proto = None
            if self.priv_protocol == "DES":
                priv_proto = usmDESPrivProtocol
            elif self.priv_protocol == "AES":
                priv_proto = usmAesCfb128Protocol

            return UsmUserData(
                self.username,
                authKey=self.auth_key if auth_proto else None,
                authProtocol=auth_proto,
                privKey=self.priv_key if priv_proto else None,
                privProtocol=priv_proto,
            )
        else:
            # SNMP v1 or v2c
            return CommunityData(
                self.community, mpModel=0 if self.snmp_version == "1" else 1
            )

    async def test_connection(self) -> bool:
        """Test the SNMP connection."""
        try:
            result = await self._get_oid(OID_SYSTEM_DESCRIPTION)
            return result is not None
        except Exception as err:
            _LOGGER.error("Connection test failed: %s", err)
            raise

    @_uses_engine
    async def _get_oid(self, oid: str) -> Any:
        """Get a single OID value."""
        await self._ensure_transport()
        errorIndication, errorStatus, errorIndex, varBinds = await get_cmd(
            self._engine,
            self._auth_data,
            self._transport,
            ContextData(),
            ObjectType(ObjectIdentity(oid)),
        )

        if errorIndication:
            self._handle_snmp_error(f"SNMP error: {errorIndication}")
            return None
        elif errorStatus:
            # The printer answered, it only has no value for this OID. That is not
            # a connection failure and must not spam the error log (issue #14).
            self._mark_connection_success()
            _LOGGER.debug(
                "Printer %s: OID %s not available (%s)",
                self.host,
                oid,
                errorStatus.prettyPrint(),
            )
            return None

        for varBind in varBinds:
            self._mark_connection_success()
            value = varBind[1]
            # SNMPv2c/v3 report missing OIDs as exception values in the varbind
            # rather than via errorStatus. Treat them the same as unsupported.
            if type(value).__name__ in (
                "NoSuchObject",
                "NoSuchInstance",
                "EndOfMibView",
            ):
                _LOGGER.debug(
                    "Printer %s: OID %s not supported (%s)",
                    self.host,
                    oid,
                    type(value).__name__,
                )
                return None
            return value.prettyPrint()

        return None

    @_uses_engine
    async def _walk_oid(self, oid: str) -> dict[str, str]:
        """Walk an OID tree (async operation) and return as dict."""
        await self._ensure_transport()

        results = {}
        async for errorIndication, errorStatus, errorIndex, varBinds in bulk_walk_cmd(
            self._engine,
            self._auth_data,
            self._transport,
            ContextData(),
            0,  # Non-repeaters
            25,  # Max-repetitions
            ObjectType(ObjectIdentity(oid)),
            lexicographicMode=False,
        ):
            # Newer pysnmp versions end the walk with this error if a printer
            # returns its values out of order. The values so far are valid.
            if errorIndication and not isinstance(errorIndication, OidNotIncreasing):
                self._handle_snmp_error(f"SNMP walk error: {errorIndication}")
                break
            elif errorStatus:
                # The printer answered, so this is no connection error (issue #14)
                self._mark_connection_success()
                _LOGGER.debug(
                    "Printer %s: OID subtree %s not available (%s)",
                    self.host,
                    oid,
                    errorStatus.prettyPrint(),
                )
                break
            else:
                # Mark success if we get any data
                if not results and varBinds:
                    self._mark_connection_success()

                for varBind in varBinds:
                    # Extract the index from the OID (last part after the base OID)
                    full_oid = str(varBind[0])
                    if full_oid.startswith(oid + "."):
                        index = full_oid[len(oid) + 1 :]
                        results[index] = str(varBind[1])
        return results

    @_uses_engine
    async def _set_oid(self, oid: str, value: str) -> bool:
        """Set an OID value."""
        try:
            await self._ensure_transport()
            errorIndication, errorStatus, errorIndex, varBinds = await set_cmd(
                self._engine,
                self._auth_data,
                self._transport,
                ContextData(),
                ObjectType(ObjectIdentity(oid), OctetString(value)),
            )

            if errorIndication or errorStatus:
                _LOGGER.error("Failed to set OID: %s", errorIndication or errorStatus)
                return False

            return True
        except Exception as err:
            _LOGGER.error("Failed to set OID: %s", err)
            return False

    async def get_system_info(self) -> dict[str, Any]:
        """Get system information.

        Raises ConnectionError if the printer does not answer the first request,
        so that callers do not wait for the timeout of all other requests.
        """
        description = await self._get_oid(OID_SYSTEM_DESCRIPTION)
        if not self.is_online:
            raise ConnectionError(f"No response from printer {self.host}")
        return {
            "description": description,
            "name": await self._get_oid(OID_SYSTEM_NAME),
            "contact": await self._get_oid(OID_SYSTEM_CONTACT),
            "location": await self._get_oid(OID_SYSTEM_LOCATION),
            "uptime": await self._get_oid(OID_SYSTEM_UPTIME),
        }

    async def get_description(self) -> Any:
        """Return only the system description (fast probe for discovery)."""
        return await self._get_oid(OID_SYSTEM_DESCRIPTION)

    async def get_device_info(self) -> dict[str, Any]:
        """Get device information."""
        device_state = await self._get_oid(OID_PRINTER_STATUS)
        serial = await self._get_oid(OID_SERIAL_NUMBER)
        mac = await self._get_oid(OID_HARDWARE_ADDRESS)

        # Convert MAC address to standard format
        if mac:
            try:
                mac_bytes = bytes.fromhex(mac.replace(" ", "").replace("0x", ""))
                mac = ":".join([f"{b:02x}" for b in mac_bytes])
            except Exception:
                pass

        # Get page counts
        page_counts = await self.get_page_counts()

        return {
            "state": PRINTER_STATUS.get(
                int(device_state) if device_state else 2, "unknown"
            ),
            "errors": await self._get_oid(OID_DEVICE_ERRORS),
            "serial_number": serial,
            "mac_address": mac,
            "memory_size": await self._get_oid(OID_MEMORY_SIZE),
            "page_count": page_counts.get("total"),  # Keep for backward compatibility
            "page_counts": page_counts,  # Detailed page counts
        }

    async def get_supplies(self) -> list[dict[str, Any]]:
        """Get all printer supplies (toner, ink, drums, etc.)."""
        descriptions = await self._walk_oid(OID_MARKER_SUPPLIES_DESCRIPTION)
        types = await self._walk_oid(OID_MARKER_SUPPLIES_TYPE)
        classes = await self._walk_oid(OID_MARKER_SUPPLIES_CLASS)
        max_capacities = await self._walk_oid(OID_MARKER_SUPPLIES_MAX_CAPACITY)
        levels = await self._walk_oid(OID_MARKER_SUPPLIES_LEVEL)

        supplies = []
        for index in descriptions.keys():
            supply_type = int(types.get(index, 1))
            supply_class = int(classes.get(index, 1))
            max_capacity = int(max_capacities.get(index, -2))
            level = int(levels.get(index, -2))
            description = descriptions[index]
            description_lower = description.lower()

            # OKI counts the pages of these units up and gives them the class
            # "other" instead of "consumed". Convert them to what is left.
            if (
                max_capacity > 0
                and level >= 0
                and "oki data" in description_lower
                and SUPPLY_TYPE.get(supply_type) in ("transferUnit", "fuser")
                and SUPPLY_CLASS.get(supply_class) == "other"
            ):
                level = max(max_capacity - level, 0)

            # Negative levels are no amounts: -2 is unknown, -3 means some is left
            percentage = None
            if max_capacity > 0 and level >= 0:
                percentage = int((level / max_capacity) * 100)

            # Extract color from description
            color = "Unknown"

            # Log the description for debugging color extraction
            _LOGGER.debug(
                "Supply %s: description='%s', extracting color...", index, description
            )

            # Check for common color names in description
            if (
                "black" in description_lower
                or "blk" in description_lower
                or "bk" in description_lower
            ):
                color = "Black"
            elif "light cyan" in description_lower or "lightcyan" in description_lower:
                color = "Light Cyan"
            elif "cyan" in description_lower:
                color = "Cyan"
            elif (
                "light magenta" in description_lower
                or "lightmagenta" in description_lower
            ):
                color = "Light Magenta"
            elif "magenta" in description_lower:
                color = "Magenta"
            elif "yellow" in description_lower or "ylw" in description_lower:
                color = "Yellow"
            elif "photo" in description_lower:
                color = "Photo"
            elif "gray" in description_lower or "grey" in description_lower:
                color = "Gray"

            _LOGGER.debug("Supply %s: extracted color='%s'", index, color)

            supplies.append(
                {
                    "index": index,
                    "description": description,
                    "color": color,
                    "type": SUPPLY_TYPE.get(supply_type, "unknown"),
                    "class": SUPPLY_CLASS.get(supply_class, "unknown"),
                    "max_capacity": max_capacity,
                    "level": level,
                    "percentage": percentage,
                }
            )

        return supplies

    async def get_input_trays(self) -> list[dict[str, Any]]:
        """Get all paper input trays."""
        descriptions = await self._walk_oid(OID_INPUT_DESCRIPTION)
        max_capacities = await self._walk_oid(OID_INPUT_MAX_CAPACITY)
        levels = await self._walk_oid(OID_INPUT_CURRENT_LEVEL)

        trays = []
        for index in descriptions.keys():
            max_capacity = int(max_capacities.get(index, -2))
            level = int(levels.get(index, -2))

            # Calculate percentage
            percentage = None
            if max_capacity > 0 and level >= 0:
                percentage = int((level / max_capacity) * 100)

            trays.append(
                {
                    "index": index,
                    "description": descriptions[index],
                    "max_capacity": max_capacity,
                    "level": level,
                    "percentage": percentage,
                }
            )

        return trays

    async def get_cover_status(self) -> str:
        """Get the status of all covers, reporting an open one first."""
        states = set((await self._walk_oid(OID_COVER_STATUS)).values())
        for value, status in (
            ("3", "open"),
            ("5", "interlock_open"),
            ("4", "closed"),
            ("6", "interlock_closed"),
        ):
            if value in states:
                return status
        return "unknown"

    async def get_display_text(self) -> str | None:
        """Get text from printer display."""
        try:
            # Try to get display buffer text
            text = await self._get_oid(f"{OID_DISPLAY_BUFFER}.1.1")
            if not text:
                return None

            # Decode hex string if it starts with 0x
            if isinstance(text, str) and text.startswith("0x"):
                try:
                    # Remove 0x prefix and decode hex to bytes, then to UTF-8 string
                    hex_str = text[2:]
                    bytes_data = bytes.fromhex(hex_str)
                    text = bytes_data.decode("utf-8", errors="ignore")
                except Exception:
                    pass  # Return as-is if decoding fails

            return text if text else None
        except Exception:
            return None

    async def get_printer_errors(self) -> str | None:
        """Get printer error messages."""
        errors = await self._get_oid(OID_DEVICE_ERRORS)
        return errors if errors and errors != "0" and errors != "" else None

    async def get_alerts(self) -> list[dict[str, Any]]:
        """Get the active alerts, most serious first."""
        severities = await self._walk_oid(OID_ALERT_SEVERITY)
        if not severities:
            return []
        codes = await self._walk_oid(OID_ALERT_CODE)
        descriptions = await self._walk_oid(OID_ALERT_DESCRIPTION)

        alerts = []
        for index, severity in severities.items():
            code = codes.get(index, "")
            code = int(code) if code.isdecimal() else 2  # 2 is unknown
            description = descriptions.get(index, "")
            try:  # pysnmp decodes all texts as Latin-1
                description = description.encode("latin-1").decode()
            except UnicodeError:
                pass
            alerts.append(
                {
                    "severity": ALERT_SEVERITY.get(severity, "other"),
                    "code": code,
                    "description": description.strip("\0 ") or f"Alert {code}",
                }
            )

        # Printers may list the same alerts in another order each time
        alerts.sort(
            key=lambda alert: (
                ALERT_SEVERITY_ORDER.index(alert["severity"]),
                alert["code"],
                alert["description"],
            )
        )
        return alerts

    async def get_page_counts(self) -> dict[str, int]:
        """Get page counts including total, color, and black/white pages."""
        # Walk the page count OID to get all marker impression counts
        # OID 1.3.6.1.2.1.43.10.2.1.4.1.x where x is the marker index
        page_counts = await self._walk_oid("1.3.6.1.2.1.43.10.2.1.4.1")

        result = {
            "total": None,
            "color": None,
            "black_and_white": None,
        }

        if not page_counts:
            return result

        # Process all page counts
        # Index 1 is usually total pages
        # Subsequent indices may be black/color depending on printer
        counts = [
            int(count) for count in page_counts.values() if count and count.isdigit()
        ]

        if len(counts) > 0:
            # First value is typically total pages
            result["total"] = counts[0]

        if len(counts) == 3:
            # Some printers report: total, color, BW
            result["color"] = counts[1]
            result["black_and_white"] = counts[2]
        elif len(counts) == 2:
            # Some printers report: color, BW (and we calculate total)
            result["color"] = counts[0]
            result["black_and_white"] = counts[1]
            if result["total"] is None:
                result["total"] = result["color"] + result["black_and_white"]

        return result

    async def get_all_data(self) -> dict[str, Any]:
        """Get all printer data."""
        return {
            "system": await self.get_system_info(),
            "device": await self.get_device_info(),
            "supplies": await self.get_supplies(),
            "trays": await self.get_input_trays(),
            "cover_status": await self.get_cover_status(),
        }

    async def set_display_text(self, text: str) -> bool:
        """Set text on printer display."""
        # Try to set display text (may not be supported on all printers)
        return await self._set_oid(f"{OID_DISPLAY_BUFFER}.1.1", text)

    async def get_manufacturer(self) -> str:
        """Extract manufacturer from system description."""
        description = await self._get_oid(OID_SYSTEM_DESCRIPTION)
        if not description:
            return "Unknown"

        # Try to extract manufacturer from description
        from .const import PRINTER_MANUFACTURERS

        description_lower = description.lower()
        for manufacturer in PRINTER_MANUFACTURERS:
            if manufacturer.lower() in description_lower:
                return manufacturer

        return "Unknown"
