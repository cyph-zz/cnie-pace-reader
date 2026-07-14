# cnie-pace-reader

<img src="screenshot.png" width="400" alt="Capture d'ecran de l'IHM cnie-pace-reader">

Lecteur PACE pour la carte d'identité française (CNIe) via Proxmark3 et OpenPACE — CLI et IHM, photo, MRZ, vérification d'intégrité.

⚠️ Usage réservé à des tests autorisés (ta propre carte, matériel dont tu es propriétaire, ou tests en environnement contrôlé).

## Structure

- `scripts/` — scripts d'automatisation (lua, python) pour piloter le client Proxmark3
- `pace/` — implémentation du protocole PACE (lecture CNIe) : APDU, secure messaging, parsing EF.CardAccess, transport Proxmark3
- `notes/` — notes techniques sur le protocole PACE et les bugs trouvés/corrigés

## Prérequis

- Client Proxmark3 installé (voir [RfidResearchGroup/proxmark3](https://github.com/RfidResearchGroup/proxmark3))
- Device Proxmark3 branché en USB
- [OpenPACE](https://github.com/frankmorgner/openpace) compilé avec les bindings Python (voir [notes/cnie_pace.md](notes/cnie_pace.md))

## Lecture de la CNIe (carte d'identité française)

Fonctionne, testé de bout en bout contre une vraie carte. Deux interfaces :
- `python3 scripts/read_cnie.py --can 123456` — CLI texte
- `python3 scripts/read_cnie_gui.py` — IHM Tkinter (CAN, étapes en direct, résultat + photo)

Voir [notes/cnie_pace.md](notes/cnie_pace.md) pour le détail du protocole, l'installation d'OpenPACE et les bugs trouvés/corrigés.

## Ressources

- [Documentation officielle Iceman](https://github.com/RfidResearchGroup/proxmark3/wiki)
- [Proxmark3 command cheatsheet](https://github.com/RfidResearchGroup/proxmark3/blob/master/doc/cheatsheet.md)
