"""Drives a Proxmark3 client (external process) to exchange raw ISO 14443-4
APDUs with a card. This is the one part of the project that is hardware- and
pm3-version-specific: the exact console text the `pm3` client prints for
`hf 14a apdu` differs across Iceman client versions, so the parsing regex
below is a best-effort default. Run with debug=True (or --debug on the CLI)
to see the raw pm3 output and adjust `_RESPONSE_RE` if it doesn't match.
"""

from __future__ import annotations

import re
import subprocess
import sys

# Calibrated against Iceman client (MacPorts build) on a real Proxmark3 +
# CNIe. Actual output for `hf 14a apdu -sk -d <hex>`:
#   [+] <<< 9000 | ..
#   [+] <<< status: 90 00 - Command successfully executed (OK).
# or, with response data:
#   [+] <<< 3128301206...9000 | 1(0.......
#   [+] <<< status: 90 00 - Command successfully executed (OK).
# The `<<< ... |` line carries the raw data+SW as one hex blob (no spaces);
# the separate `status:` line only repeats the SW with spaces.
_RESPONSE_RE = re.compile(r"<<<\s+([0-9A-Fa-f]+)\s*\|")


class Proxmark3Error(RuntimeError):
    pass


class Proxmark3Transport:
    def __init__(self, pm3_path: str = "pm3", port: str | None = None, debug: bool = False, timeout: float = 20.0):
        self.pm3_path = pm3_path
        self.port = port
        self.debug = debug
        self.timeout = timeout
        self._field_active = False

    def _run(self, command: str) -> str:
        args = [self.pm3_path]
        if self.port:
            args += ["-p", self.port]
        args += ["-c", command]
        if self.debug:
            print(f"[pm3] $ {' '.join(args)}", file=sys.stderr)
        result = subprocess.run(args, capture_output=True, text=True, timeout=self.timeout)
        if self.debug:
            print(result.stdout, file=sys.stderr)
            if result.stderr:
                print(result.stderr, file=sys.stderr)
        return result.stdout

    def transceive(self, command_apdu: bytes, activate_field: bool = False) -> bytes:
        flags = []
        if activate_field or not self._field_active:
            flags.append("-s")
            self._field_active = True
        flags.append("-k")  # keep the field on for the next exchange
        cmd = f"hf 14a apdu {' '.join(flags)} -d {command_apdu.hex()}"
        output = self._run(cmd)
        return self._parse_response(output)

    @staticmethod
    def _parse_response(output: str) -> bytes:
        match = _RESPONSE_RE.search(output)
        if not match:
            raise Proxmark3Error(
                "could not find an APDU response in pm3 output; re-run with --debug "
                f"and adjust Proxmark3Transport._RESPONSE_RE.\nRaw output:\n{output}"
            )
        return bytes.fromhex(match.group(1))
