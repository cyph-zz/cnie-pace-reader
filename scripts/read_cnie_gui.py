#!/usr/bin/env python3
"""Standalone GUI to read a French national ID card (CNIe) via PACE.

Asks for the CAN, shows each protocol step as it happens, and displays the
parsed result at the end. Pure standard library (tkinter) - no extra
dependency beyond the `eac` module from OpenPACE, see notes/cnie_pace.md.

Usage:
    python3 scripts/read_cnie_gui.py
"""

from __future__ import annotations

import argparse
import glob
import io
import json
import queue
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, ttk

from PIL import Image, ImageDraw, ImageTk

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from pace import dg2, dg14, dg_details, mrz, passive_auth  # noqa: E402
from pace.session import EF_COM_FID, PaceError, PaceSession  # noqa: E402
from pace.transport import Proxmark3Error, Proxmark3Transport  # noqa: E402

DG1_FID = bytes.fromhex("0101")
DG2_FID = bytes.fromhex("0102")
DG3_FID = bytes.fromhex("0103")
DG11_FID = bytes.fromhex("010B")
DG12_FID = bytes.fromhex("010C")
DG13_FID = bytes.fromhex("010D")
DG14_FID = bytes.fromhex("010E")
EF_SOD_FID = bytes.fromhex("011D")
CSCA_CERT_PATH = Path(__file__).resolve().parent.parent / "certs" / "csca-france-eid.pem"
DEMO_PHOTO_PATH = Path(__file__).resolve().parent.parent / "photo.png"
PHOTO_WIDTH = 160


def guess_port() -> str:
    candidates = sorted(glob.glob("/dev/tty.usbmodem*") + glob.glob("/dev/ttyACM*"))
    return candidates[0] if candidates else ""


# Fictitious data for --demo mode (screenshots without exposing a real card).
DEMO_RESULT = {
    "surname": "DUPONT",
    "given_names": "JEAN MARIE",
    "date_of_birth": "800101",
    "sex": "F",
    "nationality": "FRA",
    "document_number": "123456789",
    "date_of_expiry": "300101",
}
DEMO_DG11 = {
    "Nom complet (autre que MRZ)": "DUPONT<<JEAN<MARIE",
    "Date de naissance complete": "19800101",
    "Lieu de naissance": "PARIS<FRANCE",
    "Adresse permanente": "<1 RUE EXEMPLE<<75000<PARIS<FRA<FRANCE",
}
DEMO_DG12 = {
    "Autorite de delivrance": "PREFECTURE DE PARIS",
    "Date de delivrance": "20240101",
}
DEMO_DG13 = {
    "Tag 9F01": "170",
    "Tag 9F07": "PARIS<FRANCE",
}
DEMO_DG14 = {
    "Protocole 1": "PACE (OID 04007F00070202040204)",
    "Protocole 2": "Chip Authentication (OID 04007F00070202030204)",
}
DEMO_AUTH = {
    "Integrite DG1": "OK (integrite confirmee)",
    "Integrite DG2": "OK (integrite confirmee)",
    "Integrite DG11": "OK (integrite confirmee)",
    "Empreinte du contenu signe": "OK",
    "Signature du Document Signer": "OK",
    "Certificat - sujet": "CN=DEMO-DS-01,OU=Document Signer,O=Gouv,C=FR",
    "Certificat - emetteur": "CN=CSCA-FRANCE,O=Gouv,C=FR",
    "Certificat - validite": "2024-01-01T00:00:00 -> 2034-01-01T00:00:00",
    "Certificat - dans sa periode de validite": "oui",
    "Chaine de confiance CSCA-FRANCE": "non testee (certificat CSCA absent localement)",
}
DEMO_LOG_LINES = [
    "[DEMO] Donnees fictives - aucune carte reelle n'a ete lue.",
    "Lecture de EF.CardAccess...",
    "Protocole PACE detecte (OID 04007f00070202040204)",
    "Etape 1/4 : nonce chiffre...",
    "Etape 2/4 : mapping du generateur...",
    "Etape 3/4 : accord de cle (ECDH)...",
    "Etape 4/4 : authentification mutuelle...",
    "PACE etabli, canal securise actif.",
    "Selection de l'application eMRTD...",
    "EF.COM lu (27 octets).",
    "DG1 lu (95 octets).",
    "DG2 lu (6663 octets).",
    "DG11 lu (114 octets).",
    "DG12 lu (23 octets).",
    "DG13 lu (93 octets).",
    "DG14 lu (406 octets).",
    "EF.SOD lu (2338 octets).",
    "Lecture terminee avec succes. [DEMO]",
]


def _demo_photo_bytes() -> bytes:
    """Uses photo.png at the project root if present (not tracked by git - add
    your own for nicer screenshots), otherwise falls back to a generic
    placeholder silhouette generated on the fly."""
    if DEMO_PHOTO_PATH.exists():
        return DEMO_PHOTO_PATH.read_bytes()
    img = Image.new("RGB", (300, 400), color=(210, 213, 218))
    draw = ImageDraw.Draw(img)
    draw.ellipse((95, 70, 205, 190), fill=(160, 163, 170))
    draw.ellipse((50, 220, 250, 430), fill=(160, 163, 170))
    draw.text((100, 195), "DEMO", fill=(90, 92, 98))
    buf = io.BytesIO()
    img.save(buf, format="JPEG")
    return buf.getvalue()


class CnieReaderApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Lecteur CNIe (PACE)")
        self.events: "queue.Queue[tuple[str, object]]" = queue.Queue()
        self.worker: threading.Thread | None = None

        form = ttk.Frame(root, padding=10)
        form.grid(row=0, column=0, sticky="ew")
        root.columnconfigure(0, weight=1)

        ttk.Label(form, text="CAN (6 chiffres) :").grid(row=0, column=0, sticky="w")
        self.can_var = tk.StringVar()
        self.can_entry = ttk.Entry(form, textvariable=self.can_var, width=12)
        self.can_entry.grid(row=0, column=1, sticky="w", padx=5)

        ttk.Label(form, text="Port Proxmark3 :").grid(row=1, column=0, sticky="w")
        self.port_var = tk.StringVar(value=guess_port())
        ttk.Entry(form, textvariable=self.port_var, width=24).grid(row=1, column=1, sticky="w", padx=5)

        ttk.Label(form, text="Client pm3 :").grid(row=2, column=0, sticky="w")
        self.pm3_var = tk.StringVar(value="pm3")
        ttk.Entry(form, textvariable=self.pm3_var, width=24).grid(row=2, column=1, sticky="w", padx=5)

        self.read_button = ttk.Button(form, text="Lire la carte", command=self.start_read)
        self.read_button.grid(row=0, column=2, rowspan=3, padx=10, sticky="ns")

        self.export_button = ttk.Button(form, text="Exporter...", command=self.export_data, state="disabled")
        self.export_button.grid(row=0, column=3, rowspan=3, sticky="ns")

        self.progress = ttk.Progressbar(root, mode="indeterminate")
        self.progress.grid(row=1, column=0, sticky="ew", padx=10)

        log_frame = ttk.LabelFrame(root, text="Etapes", padding=5)
        log_frame.grid(row=2, column=0, sticky="nsew", padx=10, pady=5)
        root.rowconfigure(2, weight=1)
        self.log = tk.Text(log_frame, height=12, width=70, state="disabled", wrap="word")
        self.log.grid(row=0, column=0, sticky="nsew")
        log_frame.columnconfigure(0, weight=1)
        log_frame.rowconfigure(0, weight=1)

        self.notebook = ttk.Notebook(root)
        self.notebook.grid(row=3, column=0, sticky="nsew", padx=10, pady=(0, 10))
        root.rowconfigure(3, weight=1)

        identity_tab = ttk.Frame(self.notebook, padding=5)
        self.notebook.add(identity_tab, text="DG1/DG2")
        ttk.Label(identity_tab, text="Identite", font=("TkDefaultFont", 15, "bold")).grid(
            row=0, column=0, columnspan=2, sticky="w", pady=(0, 5)
        )

        fields_frame = ttk.Frame(identity_tab)
        fields_frame.grid(row=1, column=0, sticky="nw")
        self.result_labels: dict[str, tk.StringVar] = {}
        fields = [
            ("surname", "Nom"),
            ("given_names", "Prenoms"),
            ("date_of_birth", "Naissance (AAMMJJ)"),
            ("sex", "Sexe"),
            ("nationality", "Nationalite"),
            ("document_number", "N. document"),
            ("date_of_expiry", "Expiration (AAMMJJ)"),
        ]
        for i, (key, label) in enumerate(fields):
            ttk.Label(fields_frame, text=label + " :").grid(row=i, column=0, sticky="w")
            var = tk.StringVar(value="-")
            self.result_labels[key] = var
            ttk.Label(fields_frame, textvariable=var, font=("TkDefaultFont", 10, "bold")).grid(
                row=i, column=1, sticky="w", padx=10
            )

        self.photo_image: ImageTk.PhotoImage | None = None
        self.photo_label = ttk.Label(identity_tab)
        self.photo_label.grid(row=1, column=1, sticky="ne", padx=15)

        self.dg_texts: dict[str, tk.Text] = {}
        for key, tab_title, heading in [
            ("dg11", "DG11", "Details personnels additionnels"),
            ("dg12", "DG12", "Details du document additionnels"),
            ("dg13", "DG13", "Details optionnels (national)"),
            ("dg3", "DG3", "Empreintes"),
            ("dg14", "DG14", "Options de securite"),
            ("auth", "EF.SOD", "Authentification"),
        ]:
            self.dg_texts[key] = self._add_text_tab(tab_title, heading)

        self.last_photo_bytes: bytes | None = None
        self.last_export_data: dict = {}

        self.can_entry.focus_set()
        self.root.bind("<Return>", lambda _event: self.start_read())
        self.root.after(100, self._poll_events)

    def _add_text_tab(self, tab_title: str, heading: str) -> tk.Text:
        tab = ttk.Frame(self.notebook, padding=5)
        self.notebook.add(tab, text=tab_title)
        ttk.Label(tab, text=heading, font=("TkDefaultFont", 15, "bold")).grid(
            row=0, column=0, sticky="w", pady=(0, 5)
        )
        text = tk.Text(tab, height=12, width=70, state="disabled", wrap="word")
        text.grid(row=1, column=0, sticky="nsew")
        tab.columnconfigure(0, weight=1)
        tab.rowconfigure(1, weight=1)
        return text

    def _show_kv(self, text_widget: tk.Text, fields: dict[str, str], empty_message: str) -> None:
        text_widget.configure(state="normal")
        text_widget.delete("1.0", "end")
        if not fields:
            text_widget.insert("end", empty_message)
        else:
            for label, value in fields.items():
                text_widget.insert("end", f"{label} : {value}\n")
        text_widget.configure(state="disabled")

    def _log(self, message: str) -> None:
        self.log.configure(state="normal")
        self.log.insert("end", message + "\n")
        self.log.see("end")
        self.log.configure(state="disabled")

    def _reset_result(self) -> None:
        for var in self.result_labels.values():
            var.set("-")
        self.photo_image = None
        self.photo_label.configure(image="", text="", relief="flat")
        for text_widget in self.dg_texts.values():
            text_widget.configure(state="normal")
            text_widget.delete("1.0", "end")
            text_widget.configure(state="disabled")
        self.last_photo_bytes = None
        self.last_export_data = {}
        self.export_button.configure(state="disabled")

    def start_read(self) -> None:
        if self.worker and self.worker.is_alive():
            return
        can = self.can_var.get().strip()
        if not (can.isdigit() and len(can) == 6):
            self._log("Erreur : le CAN doit contenir exactement 6 chiffres.")
            return

        self.log.configure(state="normal")
        self.log.delete("1.0", "end")
        self.log.configure(state="disabled")
        self._reset_result()
        self.read_button.configure(state="disabled")
        self.progress.start(12)

        self.worker = threading.Thread(
            target=self._run_read, args=(can, self.port_var.get().strip(), self.pm3_var.get().strip()), daemon=True
        )
        self.worker.start()

    def export_data(self) -> None:
        directory = filedialog.askdirectory(title="Choisir le dossier d'export")
        if not directory:
            return
        out = Path(directory)

        if self.last_photo_bytes:
            ext = ".jp2" if self.last_photo_bytes.startswith(dg2.JPEG2000_MAGIC) else ".jpg"
            (out / f"photo{ext}").write_bytes(self.last_photo_bytes)

        if self.last_export_data:
            (out / "donnees.json").write_text(json.dumps(self.last_export_data, indent=2, ensure_ascii=False))

        self._log(f"Exporte vers {out}")

    def load_demo_data(self) -> None:
        """Fills the window with fictitious data (--demo) - no card involved,
        safe to screenshot and share publicly."""
        self.root.title("Lecteur CNIe (PACE) - DEMO (donnees fictives)")
        for line in DEMO_LOG_LINES:
            self.events.put(("log", line))
        self.events.put(("result", DEMO_RESULT))
        self.events.put(("photo", _demo_photo_bytes()))
        self.events.put(("dg11", DEMO_DG11))
        self.events.put(("dg12", DEMO_DG12))
        self.events.put(("dg13", DEMO_DG13))
        self.events.put(("dg14", DEMO_DG14))
        self.events.put(("auth", DEMO_AUTH))
        self.events.put(("done", None))

    @staticmethod
    def _check_passive_auth(sod_raw: bytes, dg_raw: dict[int, bytes]) -> dict[str, str]:
        signed_data = passive_auth.parse_sod(sod_raw)
        hash_name, expected_hashes = passive_auth.get_dg_hashes(signed_data)
        hash_results = passive_auth.verify_dg_hashes(hash_name, expected_hashes, dg_raw)
        sig_result = passive_auth.verify_signature(signed_data)

        fields = {f"Integrite DG{dg}": status for dg, status in sorted(hash_results.items())}
        fields["Empreinte du contenu signe"] = "OK" if sig_result["digest_matches"] else "ECHEC"
        fields["Signature du Document Signer"] = "OK" if sig_result["signature_valid"] else "ECHEC"
        if sig_result["certificate"]:
            cert = sig_result["certificate"]
            fields["Certificat - sujet"] = cert["subject"]
            fields["Certificat - emetteur"] = cert["issuer"]
            fields["Certificat - validite"] = f"{cert['valide_du']} -> {cert['valide_au']}"
            fields["Certificat - dans sa periode de validite"] = "oui" if cert["actuellement_dans_periode_de_validite"] else "NON"

        if sig_result.get("dsc_der") and CSCA_CERT_PATH.exists():
            chain = passive_auth.verify_csca_chain(sig_result["dsc_der"], str(CSCA_CERT_PATH))
            fields["Chaine de confiance CSCA-FRANCE"] = "OK" if chain["verified"] else "non verifiee"
            fields["Chaine de confiance - detail"] = chain["note"]
        else:
            fields["Chaine de confiance CSCA-FRANCE"] = "non testee (certificat CSCA absent localement)"
        return fields

    def _run_read(self, can: str, port: str, pm3_path: str) -> None:
        try:
            transport = Proxmark3Transport(pm3_path=pm3_path or "pm3", port=port or None)
            session = PaceSession(transport, can=can, on_progress=lambda msg: self.events.put(("log", msg)))

            session.establish()
            session.select_application()
            dg_raw: dict[int, bytes] = {}

            ef_com = session.read_file(EF_COM_FID)
            self.events.put(("log", f"EF.COM lu ({len(ef_com)} octets)."))
            dg1 = session.read_file(DG1_FID)
            dg_raw[1] = dg1
            self.events.put(("log", f"DG1 lu ({len(dg1)} octets)."))

            mrz_string = mrz.extract_mrz_string(dg1)
            fields = mrz.parse_td1(mrz_string)
            self.events.put(("result", fields))

            try:
                dg2_data = session.read_file(DG2_FID)
                dg_raw[2] = dg2_data
                self.events.put(("log", f"DG2 lu ({len(dg2_data)} octets)."))
                image_bytes = dg2.extract_image_bytes(dg2_data)
                self.events.put(("photo", image_bytes))
            except (PaceError, ValueError) as exc:
                self.events.put(("log", f"Photo non disponible : {exc}"))

            for dg_number, dg_key, fid, labels in [
                (11, "dg11", DG11_FID, dg_details.DG11_LABELS),
                (12, "dg12", DG12_FID, dg_details.DG12_LABELS),
                (13, "dg13", DG13_FID, dg_details.DG13_LABELS),
            ]:
                try:
                    raw = session.read_file(fid)
                    dg_raw[dg_number] = raw
                    self.events.put(("log", f"{dg_key.upper()} lu ({len(raw)} octets)."))
                    self.events.put((dg_key, dg_details.decode(raw, labels)))
                except (PaceError, ValueError) as exc:
                    self.events.put(("log", f"{dg_key.upper()} non disponible : {exc}"))

            try:
                dg3 = session.read_file(DG3_FID)
                dg_raw[3] = dg3
                self.events.put(("log", f"DG3 lu ({len(dg3)} octets) - inattendu, normalement protege."))
                self.events.put(("dg3", {"Taille brute": f"{len(dg3)} octets", "Donnees (hex)": dg3.hex()}))
            except (PaceError, ValueError) as exc:
                self.events.put(("log", f"DG3 (empreintes) non accessible : {exc}"))

            try:
                dg14_data = session.read_file(DG14_FID)
                dg_raw[14] = dg14_data
                self.events.put(("log", f"DG14 lu ({len(dg14_data)} octets)."))
                entries = dg14.decode(dg14_data)
                fields = {f"Protocole {i + 1}": f"{e['label']} (OID {e['oid']})" for i, e in enumerate(entries)}
                self.events.put(("dg14", fields))
            except (PaceError, ValueError) as exc:
                self.events.put(("log", f"DG14 non disponible : {exc}"))

            try:
                sod_raw = session.read_file(EF_SOD_FID)
                self.events.put(("log", f"EF.SOD lu ({len(sod_raw)} octets)."))
                self.events.put(("auth", self._check_passive_auth(sod_raw, dg_raw)))
            except (PaceError, ValueError) as exc:
                self.events.put(("log", f"EF.SOD non disponible : {exc}"))

            self.events.put(("log", "Lecture terminee avec succes."))
        except (PaceError, Proxmark3Error, ValueError) as exc:
            self.events.put(("log", f"Echec : {exc}"))
        except Exception as exc:  # noqa: BLE001 - surface any unexpected error in the GUI rather than crash silently
            self.events.put(("log", f"Erreur inattendue : {exc!r}"))
        finally:
            self.events.put(("done", None))

    def _show_photo(self, image_bytes: bytes) -> None:
        try:
            image = Image.open(io.BytesIO(image_bytes))
            image.load()
        except Exception as exc:  # noqa: BLE001 - decoding failures shouldn't crash the GUI
            self._log(f"Impossible de decoder la photo : {exc!r}")
            return
        ratio = PHOTO_WIDTH / image.width
        image = image.resize((PHOTO_WIDTH, int(image.height * ratio)))
        self.photo_image = ImageTk.PhotoImage(image)
        self.photo_label.configure(image=self.photo_image, relief="groove")

    def _poll_events(self) -> None:
        try:
            while True:
                kind, payload = self.events.get_nowait()
                if kind == "log":
                    self._log(str(payload))
                elif kind == "result":
                    for key, var in self.result_labels.items():
                        var.set(payload.get(key, "-"))
                    self.last_export_data["identite"] = payload
                elif kind == "photo":
                    self._show_photo(payload)
                    self.last_photo_bytes = payload
                elif kind in self.dg_texts:
                    self._show_kv(self.dg_texts[kind], payload, "Aucune donnee (data group vide ou non presente).")
                    self.last_export_data[kind] = payload
                elif kind == "done":
                    self.progress.stop()
                    self.read_button.configure(state="normal")
                    if self.last_export_data or self.last_photo_bytes:
                        self.export_button.configure(state="normal")
        except queue.Empty:
            pass
        self.root.after(100, self._poll_events)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--demo", action="store_true",
        help="Remplit la fenetre avec des donnees fictives (aucune carte lue) - pour captures d'ecran a partager.",
    )
    args = parser.parse_args()

    root = tk.Tk()
    app = CnieReaderApp(root)
    if args.demo:
        app.load_demo_data()
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
