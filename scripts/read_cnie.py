#!/usr/bin/env python3
"""Read the contactless chip of a French national ID card (CNIe) via PACE,
using a Proxmark3 as the raw card reader and OpenPACE for the PACE/secure
messaging cryptography.

Only ever run this against your own card, or a card you're otherwise
authorized to test. The CAN is the 6-digit "Card Access Number" printed on
the back of the card.

Usage:
    python3 read_cnie.py --can 123456 [--debug] [--pm3-path pm3] [--port /dev/tty.usbmodemXXXX]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pace.session import EF_COM_FID, PaceError, PaceSession  # noqa: E402
from pace.transport import Proxmark3Transport  # noqa: E402

DG1_FID = bytes.fromhex("0101")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--can", required=True, help="6-digit Card Access Number printed on the card")
    parser.add_argument("--pm3-path", default="pm3", help="path to the pm3 client binary (default: pm3)")
    parser.add_argument("--port", default=None, help="Proxmark3 serial port, e.g. /dev/tty.usbmodemXXXX")
    parser.add_argument("--pace-index", type=int, default=0,
                         help="index into EF.CardAccess's PACEInfo list, if more than one is advertised")
    parser.add_argument("--debug", action="store_true", help="print raw pm3 output and protocol details")
    args = parser.parse_args()

    if not (args.can.isdigit() and len(args.can) == 6):
        parser.error("--can must be exactly 6 digits")

    transport = Proxmark3Transport(pm3_path=args.pm3_path, port=args.port, debug=args.debug)
    session = PaceSession(transport, can=args.can, pace_index=args.pace_index, debug=args.debug)

    try:
        session.establish()
        print("PACE handshake OK - secure messaging established.")

        session.select_application()
        print("Selected the eMRTD/eID application.")

        ef_com = session.read_file(EF_COM_FID)
        print(f"EF.COM ({len(ef_com)} bytes): {ef_com.hex()}")

        dg1 = session.read_file(DG1_FID)
        print(f"DG1 / MRZ ({len(dg1)} bytes): {dg1.hex()}")
    except PaceError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
