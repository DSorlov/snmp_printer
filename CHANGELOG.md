# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- SNMP engines are now closed after discovery, network scans, setup and options
  checks, and when a printer is unloaded. Before, each one kept a socket and a
  timer running until Home Assistant was restarted, so CPU and memory usage grew
  steadily (Issue #43)
- A printer that is off is now recognized as offline: the status is `offline` and the
  last known values stay. Before, they were replaced by empty ones
- Home Assistant no longer waits for minutes at startup while a printer is off
  (Issue #42, approach based on upstream pull request #47 by Marcin Bielecki)
- A printer that returns an error for a single value is no longer treated as offline
- Setup and options now report "failed to connect" if the printer does not answer.
  The options dialog no longer hangs in this case
- Supply type and class were read from each other's OID (Issue #36). The `type`
  attribute of supply sensors now shows the real type, for example `opc` instead
  of `toner` for a drum. Check automations that use this attribute.
- The cover status was always `unknown` because the wrong OID was read (see
  Issue #14). With several covers, an open one is reported first. Existing
  installations keep the sensor disabled until it is enabled by hand.
- Printers that are already configured are no longer probed again when they are
  rediscovered, and SNMP MIB files are no longer loaded in the event loop
  (upstream pull request #48 by Uwe Grimm)
- The status sensor no longer fails while a printer is warming up or reports the
  status `other`, for example in sleep mode. Reported with a suggested fix by
  ironboy1 (Issue #45)
- Supplies that only report that some is left are no longer shown as 50 %, but as
  unknown. Taken from the
  [fork by tritanium73](https://github.com/tritanium73/snmp_printer)
- A printer that is already configured can no longer be added again by hand, also
  based on the fork by tritanium73. If the serial number is already known, the
  message is now "already configured" instead of "failed to connect"
- Light cyan and light magenta supplies are no longer reported as cyan and magenta
  (upstream issue #37, fix by Steven D from upstream pull request #41)
- Toner and drums of the same color no longer share one name. They are now called,
  for example, "Cyan toner" and "Cyan drum". The transfer unit, fuser and waste
  toner box got translated names. If a name would not be unique, the description
  from the printer is used. Existing entity IDs do not change

### Changed
- The errors sensor is now called alerts and shows the most serious alert of the
  printer, for example an empty toner. All alerts are listed in its attributes. Before,
  it only showed an error counter, which is now an attribute. Entity IDs do not
  change, but check automations that use this sensor
- OKI printers: the transfer unit and fuser now show how much is left. These
  printers count the used pages up, so a nearly new unit was shown as almost empty.
  The history of these sensors has a jump at the update.
- `pysnmp` is no longer pinned to one version, so it can follow the version that
  Home Assistant uses.
- Home Assistant 2025.2 is now stated as the minimum version. Older versions could
  not open the configuration dialog before either.
- The documentation and issue links in Home Assistant now lead to this fork.

## [1.3.0] - 2026-07-15

### Added
- Optional DNS-based device naming (Issue #19): device names can now use the
  reverse-DNS short hostname or FQDN instead of the SNMP name, configurable per
  printer under the integration options. Falls back to the SNMP name when the
  lookup fails.
- Network range scanning (Issue #12): the "Add" flow now offers a menu to either
  enter a printer manually or scan a network range (CIDR, e.g. `192.168.10.0/24`)
  to discover SNMP printers, including on subnets other than Home Assistant's own.

### Changed
- Reverse-DNS lookups run in an executor and are cached to avoid per-poll work.
- Network scans probe hosts concurrently, skip already-configured printers, and
  log unreachable hosts at debug level to avoid noise.
- Refactored the model/manufacturer extraction into shared helpers used by both
  discovery paths.

## [1.2.0] - 2026-07-15

### Fixed
- Blocking `listdir`/`open` calls during setup: the SNMP engine (which loads MIBs
  from disk) is now created in an executor so it no longer blocks the Home
  Assistant event loop (Issue #20)
- Repeated `noSuchName` error spam: OIDs a printer does not expose (e.g. cover
  status) are now treated as "unsupported" and logged at debug level instead of
  being logged as connection errors on every poll (Issue #14)
- SNMPv2c/v3 missing-OID exception values (`NoSuchObject`, `NoSuchInstance`,
  `EndOfMibView`) are now handled the same way as unsupported OIDs

### Changed
- Updated `pysnmp` to 7.1.27 and aligned the pinned version between
  `manifest.json` and `requirements.txt`
- CI: bumped `actions/checkout` to v7 and added Python 3.13 to the test matrix

## [1.1.0] - 2025-10-14

### Added
- Cached values feature: Integration now remembers last known sensor values when printer is offline (Issue #3)
- Offline status indication in sensor attributes with timestamp of last successful data fetch
- Status sensor now shows "offline" state when using cached data

### Fixed
- Reduced excessive SNMP error logging when printer is offline (Issue #6)
- SNMP errors now log once as ERROR, then at WARNING level every 5 minutes to prevent log spam
- Connection recovery is properly logged when printer comes back online

## [1.0.0] - 2025-10-01

### Added
- Initial release
- SNMP v1, v2c, and v3 support
- Automatic printer discovery via Zeroconf/mDNS (a bit slow due to pulling snmp values but works)
- Manual printer configuration
- Support for major printer brands (Brother, Canon, HP, Konica Minolta, Kyocera, Lexmark, OKI, Panasonic, Ricoh, Samsung, Sharp, Xerox)
- Support for MIB and MIBII
- Wide sensor coverage:
  - Printer status sensor with attributes
  - Cover status sensor
  - Total pages sensor with color/BW breakdown
  - Toner/ink level sensors
  - Paper tray sensors
  - Waste container sensor
  - Drum unit sensors
  - Other consumable sensors
- Device information display (manufacturer, serial number, MAC address)
- Automatic web interface link detection (check if web gui reachable)
- Display text service for printer displays (make amazing automations!)
- Localization support