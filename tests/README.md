# SNMP warning regression tests

Run without a Home Assistant installation or a real printer:

```sh
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
```

The tests import the actual SNMP client with PySNMP 7.1.27 and use a local
UDP responder for SNMP v1/v2c replies and an end-of-MIB walk response. They
reject `open` and `os.listdir` on the event-loop thread throughout cold
initialization, numeric OID resolution and reply handling. Initialization
races and recovery after an initialization failure are covered as well.

Discovery and device-info methods are loaded from their source with AST and
executed against small test doubles. This keeps the suite runnable with the
repository's Python 3.11/3.12/3.13 matrix without installing a particular HA
Core version. These checks cover known-host short-circuiting, new-device
discovery, host updates after an IP change, normal `AbortFlow` propagation,
real processing errors, and constructor-based `DeviceInfo` initialization.
They are isolated method tests, not full Home Assistant integration tests.
Fixtures use test identities and reserved documentation IP addresses.

## Manual validation, 2026-12-13

The same fixes were tested on the user's existing `.197` installation:

- Home Assistant OS, Core 2026.12.2, Python 3.14.10, PySNMP 7.1.27.
- Canon TS705, reported as TS700 series, SNMP v2c.
- Tested together with the separate offline-cache fix in upstream PR #47
  (`63f5730069c4a29e11ea008546fbb497364f12cd`). That author's changes are
  not included in this PR.
- Created an HA configuration/SSL backup and separate copies of the files
  before replacing code. No printer config entry or entity-registry writes.
- After the final restart: HA reached `RUNNING`; configuration validation
  returned valid, with no errors or warnings.
- SNMP Printer setup took 12.11 seconds on the final restart. This is the
  integration setup time, not the complete HA startup time or a benchmark.
- Status and page-count sensors continued reporting during normal polling.
- All 12 existing entity IDs, unique IDs, device IDs, name overrides,
  options, area assignments and aliases matched the pre-change snapshot.
- No further blocking-MIB-I/O, `DeviceInfo` item-assignment deprecation or
  `already_configured` discovery-error messages were found in the fresh
  startup/polling logs. The standard custom-integration loader warning remains.
- Nine warning-regression tests and seven separate PR-47 offline-cache/ID
  regression checks passed locally (16 total). This repository includes the
  nine tests for the changes submitted here.

The live printer returned `idle`. The final run does **not** establish that
the physical printer stayed powered off throughout startup, nor does it test
SNMP v3 or every printer model. No real printer configuration was changed.
