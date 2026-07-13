# Lecture de la CNIe via PACE

**Statut : fonctionne.** Testé avec succès de bout en bout contre une vraie CNIe
(PACE établi, `EF.COM` et `DG1`/MRZ lus) le 2026-07-13.

**Fonctionnalités additionnelles (2026-07-13)** :
- ✅ Lecture DG3 (tentative, échec attendu SW 6982), DG11/DG12/DG13/DG14
- ✅ Export photo + JSON (IHM)
- ⛔ Active Authentication : DG15 absent sur cette carte (SW 6A82) - cette CNIe utilise
  Chip Authentication à la place, pas les deux
- ✅ Passive Authentication (EF.SOD) : intégrité par DG + signature CMS + certificat DSC,
  vérifiés avec succès. Chaîne de confiance CSCA-FRANCE non vérifiable (voir section dédiée)
- 🟡 Chip Authentication : protocole identifié et en grande partie implémenté
  (`pace/session.py::establish_chip_authentication`), mais pas encore fonctionnel de bout
  en bout - voir "Chip Authentication : état d'avancement" plus bas

## Contexte légal / éthique

La nouvelle carte d'identité française (CNIe, depuis août 2021) contient une puce sans
contact conforme ICAO 9303, imposée par le règlement UE 2019/1157. L'accès à la puce est
protégé par **PACE** (Password Authenticated Connection Establishment), qui nécessite de
connaître une donnée imprimée sur la carte physique (le CAN, ou à défaut la MRZ) — donc
de posséder physiquement la carte. Ce script est prévu pour lire **sa propre carte**
uniquement.

## Protocole

1. `SELECT` + `READ BINARY` de `EF.CardAccess` (FID `011C`), en clair, avant toute
   authentification — ce fichier liste les mécanismes PACE que la carte supporte
   (`pace/cardaccess.py`).
2. `MSE:Set AT` pour annoncer le protocole PACE choisi + le type de secret (CAN = `0x02`).
3. Quatre échanges `General Authenticate` (nonce chiffré, mapping du générateur, accord
   de clé, authentification mutuelle) — tag ISO `0x86`, données enveloppées dans `0x7C`.
   Chaque étape appelle une fonction `PACE_STEP*` d'OpenPACE ; ce script ne fait que
   transporter les octets entre la carte et la bibliothèque (`pace/session.py`).
4. Une fois PACE établi, toutes les APDU suivantes (sélection de l'application eMRTD,
   lecture de `EF.COM`/`DG1`) sont enveloppées en Secure Messaging (AES-CBC + CMAC,
   `pace/secure_messaging.py`).

## Pourquoi OpenPACE plutôt qu'une implémentation maison

PACE utilise un échange Diffie-Hellman sur courbe elliptique (mapping générique) suivi
d'une dérivation de clés — une erreur de crypto ici est un bug silencieux, quasi
impossible à diagnostiquer sans vecteurs de test officiels (je n'ai pas pu récupérer les
vecteurs numériques exacts d'ICAO 9303 partie 11 / BSI TR-03110 via les outils
disponibles). Ce projet s'appuie donc sur
[OpenPACE](https://github.com/frankmorgner/openpace) (bibliothèque C mature, utilisée par
OpenSC pour lire le "neuer Personalausweis" allemand) pour toute la cryptographie PACE
(`PACE_STEP1`…`PACE_STEP3D`, `EAC_encrypt`/`EAC_decrypt`/`EAC_authenticate`).

Le padding ISO/IEC 7816-4 et la vérification de MAC pour le Secure Messaging sont en
revanche écrits ici en Python (`pace/secure_messaging.py`) : les bindings Python
d'OpenPACE n'exposent pas `EAC_add_iso_pad`/`EAC_remove_iso_pad`/
`EAC_verify_authentication` (vérifié dans `bindings/eac.i` du dépôt), seulement
`EAC_encrypt`, `EAC_decrypt`, `EAC_authenticate`, `EAC_increment_ssc`, `EAC_reset_ssc`,
`EAC_set_ssc`. Le padding/MAC est une opération mécanique bien documentée (contrairement à
PACE lui-même), donc un risque nettement plus faible.

Le parseur d'`EF.CardAccess` (`pace/cardaccess.py`) est écrit à la main plutôt que via une
lib ASN.1 générique — testé avec succès contre le fichier `EF.CardAccess` de test fourni
dans `bindings/python/example.py` d'OpenPACE (carte de test "BDr GmbH - Testkarte v2.0").

## Installer OpenPACE (bindings Python)

```bash
git clone https://github.com/frankmorgner/openpace.git vendor/openpace
cd vendor/openpace
./bootstrap
./configure --enable-python
make
sudo make install                      # installe libeac dans /usr/local/lib
cd bindings/python
python3 setup.py install --user        # PAS avec sudo (sinon fichiers root, cf. plus bas)
```

Nécessite : OpenSSL (dev headers), autoconf/automake/libtool, swig, et `gengetopt`
(sert uniquement à construire l'outil CLI `cvc-create`, pas au module Python — sur macOS
via MacPorts : `sudo port install gengetopt`, ou Homebrew : `brew install gengetopt`).

Testé et validé avec OpenSSL 1.1.1 (MacPorts, `-I/opt/local/include/openssl-1.1
-L/opt/local/lib/openssl-1.1` passés en `CRYPTO_CFLAGS`/`CRYPTO_LIBS` à `./configure`).
Le premier essai avec OpenSSL 3.6.3 (Homebrew) semblait échouer à l'étape de calcul du
secret partagé ECDH, mais la vraie cause était ailleurs (voir "Bugs trouvés" plus bas) -
OpenSSL 3.x fonctionnerait probablement aussi, non re-testé après coup.

Si `python3 setup.py install` a été lancé une fois avec `sudo` par erreur, les fichiers
`OpenPACE.egg-info/`, `build/`, `dist/` dans `bindings/python/` appartiennent à `root` et
bloquent les réinstalls suivants (`Cannot update time stamp`) - les supprimer avec
`sudo rm -rf` puis reprendre sans `sudo`.

## Bugs trouvés en testant contre une vraie carte

Trois bugs bloquants ont été identifiés et corrigés en testant contre une CNIe réelle
(aucun n'était visible en relisant le code ou en simulant PACE en local) :

1. **`eac.EAC_init()` jamais appelé** (`pace/session.py`). Sans cet appel, les OID
   dynamiques de PACE (ex: AES-256/ECDH-GM) ne sont pas enregistrés auprès d'OpenSSL,
   et `EAC_CTX_init_ef_cardaccess` retombe silencieusement sur un protocole par défaut
   non défini (visible via `EAC_CTX_print_private`: `OID: UNDEF`, `Cipher: DES-EDE-CBC`) au
   lieu d'échouer bruyamment. Symptôme: `PACE_STEP3B_generate_ephemeral_key` renvoie `None`.
2. **CLA du General Authenticate** : les 3 premières étapes (nonce, mapping, accord de
   clé) doivent utiliser `CLA=0x10` (chaînage), mais la 4ᵉ (authentification mutuelle,
   dernière de la chaîne) doit utiliser `CLA=0x00` - sinon SW `6883` "Last command of the
   chain expected".
3. **`EAC_CTX_set_encryption_ctx(ctx, EAC_ID_PACE)` jamais appelé** après le handshake -
   sans lui, `ctx->key_ctx` reste `NULL` et tout `EAC_encrypt`/`EAC_authenticate` échoue.
4. **Formule de padding du MAC en Secure Messaging** différente entre commande et
   réponse - trouvée en lisant `src/sm/sm-iso.c` d'OpenSC (qui pilote les mêmes primitives
   OpenPACE pour les cartes d'identité allemandes), faute de vecteurs de test officiels :
   - **Commande** : padder le header seul (4 octets → 16), PUIS - seulement s'il y a un
     DO'87'/DO'97' - concaténer et padder à nouveau l'ensemble.
   - **Réponse** : un seul padding de DO'87'+DO'99' (pas de header côté réponse).
5. **`read_file()` s'arrêtait bien avant la fin des gros fichiers** (`DG2`/photo, ~6.6 Ko) :
   la logique "réponse plus courte que demandée ⇒ fin de fichier" est fausse sur cette
   carte - un `READ BINARY` peut renvoyer moins que le `Le` demandé sans que ce soit la fin
   du fichier (plafond de taille de réponse par APDU en Secure Messaging). Corrigé en lisant
   d'abord l'en-tête TLV du fichier (`75 82 1A03...` pour `DG2`) pour connaître sa vraie
   longueur totale, puis en bouclant jusqu'à l'atteindre - au lieu de déduire la fin de
   fichier de la taille de chaque réponse.

De plus, l'`EF.CardAccess` réel de la CNIe contenait deux entrées `PACEInfo` (Generic
Mapping et Integrated Mapping, toutes deux AES-256) mais pas de `PACEDomainParameterInfo`
- le contournement `build_minimal_ef_cardaccess()` (trouvé en testant avec un vieux
fichier `EF.CardAccess` de test qui, lui, en contenait une et faisait planter OpenPACE)
reste actif par précaution mais ne s'est pas avéré nécessaire sur cette carte précise.

## Limite connue : le transport Proxmark3

`pace/transport.py` pilote le client `pm3` en sous-processus (`pm3 -c "hf 14a apdu ..."`)
et parse la sortie texte pour extraire la réponse APDU. Calibré et validé contre le
client Iceman installé via MacPorts (`pm3` dans le PATH) : le format réel est
`[+] <<< <hex data+SW> | <ascii>` (`_RESPONSE_RE` dans `pace/transport.py`). Le champ RF
du Proxmark3 reste actif entre deux invocations séparées du client tant que `-k` est
utilisé, ce qui permet à `Proxmark3Transport` de lancer un sous-processus `pm3` par APDU
sans perdre la session avec la carte. Si une autre version du client produit un format
différent, `scripts/read_cnie.py --debug` affiche la sortie brute pour recalibrer.

## Portée des données lisibles

Après PACE seul (sans Terminal Authentication / certificat de terminal délivré par
l'ANTS), seules les données "de base" sont accessibles — `EF.COM`, `DG1` (MRZ) et, en
pratique sur la CNIe testée, `DG2` (photo). Les données plus sensibles (empreintes)
peuvent rester restreintes par les droits d'accès du document.

`pace/dg2.py` extrait l'image de `DG2` en cherchant directement sa signature binaire
(JPEG `FF D8 FF`, ou JPEG2000 `00 00 00 0C 6A 50 20 20 0D 0A 87 0A`) plutôt qu'en parsant
intégralement l'enveloppe biométrique CBEFF (ICAO 9303-10 / ISO 19794-5) - suffisant en
pratique et plus simple à maintenir. La photo de la CNIe testée est en **JPEG2000**, pas
JPEG classique.

Le Pillow installé via **conda** (`9.4.0` par défaut sur cette machine) n'a pas le
décodeur JPEG2000 (`PIL.features.check("jpg_2000")` retourne `False`) - erreur
`decoder jpeg2k not available` à l'affichage. Corrigé en réinstallant Pillow via pip
(`python3 -m pip install --upgrade --force-reinstall pillow`), dont les wheels officielles
embarquent openjpeg.

## Chip Authentication : état d'avancement (2026-07-13)

Objectif : renforcer le canal PACE avec Chip Authentication (CA), en utilisant la clé
publique statique de la carte lue dans `DG14`. Progrès réel, mais **pas encore
fonctionnel de bout en bout**.

Ce qui a été découvert/corrigé (chacun un vrai obstacle, pas une supposition) :

1. **CA n'est PAS un simple MSE:Set AT avec la clé embarquée** (hypothèse initiale
   fausse, SW `6A80`). En lisant `src/sm/sm-eac.c` d'OpenSC (`perform_chip_authentication_ex`),
   le vrai flux est : `MSE:Set AT` avec **seulement l'OID** (tag `80`), PUIS un
   `General Authenticate` séparé portant notre clé éphémère sous tag **`80`** (pas `81`/`83`
   comme dans PACE), qui renvoie un nonce (tag `81`) et un jeton (tag `82`).
2. **`EAC_CTX_init_ca(ctx, protocol_nid, curve)` a besoin d'un vrai NID OpenSSL**, pas
   d'un entier arbitraire. Les constantes Python `eac.id_CA_*` sont des instantanés figés
   à `0` (capturés avant `EAC_init()`), et `eac.OBJ_txt2nid()` (qui wrap l'`OBJ_txt2nid`
   standard d'OpenSSL) ne trouve jamais les OID enregistrés dynamiquement par OpenPACE -
   confirmé en le testant aussi sur l'OID PACE, qui échoue pareil bien qu'il fonctionne en
   interne. Solution : OpenPACE a sa PROPRE fonction `EAC_OBJ_txt2nid()` en C, jamais
   exposée par les bindings SWIG, mais appelable directement en `ctypes` contre
   `libeac.3.dylib` déjà chargée (`pace/session.py::_oid_to_nid`).
3. **`EAC_CTX_init_ca()` ne génère pas de paire de clés éphémères** - `CA_STEP2_get_eph_pubkey`
   échoue avec "no EC public key" sinon. La suite de tests d'OpenPACE obtient cette clé
   via Terminal Authentication (qu'on ne peut pas faire, pas de certificat ANTS) ; à la
   place, une clé EC éphémère est générée directement via `cryptography` et injectée avec
   `CA_set_key(ctx, priv_der, b"")`.

Avec ces trois corrections, `MSE:Set AT` et le `General Authenticate` renvoient tous
les deux SW `9000` (acceptés par la carte) - mais la réponse déchiffrée du
`General Authenticate` est vide (`7C 00`, ni nonce ni jeton), donc `CA_STEP4`/`CA_STEP6`
ne peuvent pas s'exécuter. Les tags/P1/P2 utilisés ont été recroisés avec succès contre
DEUX implémentations matures (OpenSC `sm-eac.c`, open-eCard `ChipAuthenticationImpl.kt`) -
tous identiques aux miens - donc la cause reste non identifiée, probablement une
particularité de cette carte française (les deux références ciblent des cartes
allemandes/npa).

**Conclusion (après recherche du 2026-07-13) : CA n'apporte aucun bénéfice pratique ici.**
Le projet [cnie-python-tools](https://github.com/hufon/cnie-python-tools) (le plus
récent et le plus spécifique à la CNIe trouvé, mis à jour activement) implémente
**PACE seul, sans Chip Authentication ni EAC**, et son README classe explicitement CA
dans la même catégorie qu'EAC/Terminal Authentication : toutes deux nécessitent un
certificat gouvernemental pour apporter un bénéfice réel. CA seul renforcerait le canal
(protection anti-clonage) mais ne débloquerait PAS DG3 (empreintes) - seule Terminal
Authentication (impossible sans certificat ANTS) le permettrait. Notre lecture actuelle
(PACE + tous les DG accessibles + Passive Authentication) a donc une parité fonctionnelle
complète avec la référence externe la plus à jour sur le sujet. Le code de
`establish_chip_authentication` reste dans `pace/session.py` si quelqu'un veut reprendre
l'investigation, mais ce n'est plus une priorité.

## Certificat CSCA (optionnel, non versionné)

`certs/` n'est pas inclus dans le dépôt (fichier tiers, pas notre code) - `pace/passive_auth.py`
et l'IHM gèrent son absence proprement (la vérification de chaîne de confiance affiche juste
"non testée" au lieu d'échouer). Pour l'activer :

1. Aller sur <https://ants.gouv.fr/home/csca-e-id>
2. Cliquer sur "Download the certificate" (necessite JS - pas telechargeable via curl direct)
3. Dezipper l'archive, copier `eID-FRANCE.pem` vers `certs/csca-france-eid.pem`

Empreinte SHA-256 publiée par l'ANTS pour vérification de l'intégrité du téléchargement :
`B3:3E:A6:3B:9B:E0:10:82:D9:80:71:A2:91:11:75:7C:72:25:7E:BA:80:D7:20:5D:21:FA:35:43:6C:29:FE:7C`.

Note : ce certificat racine ("eID-FRANCE") ne permet PAS de vérifier la signature du DSC
observé sur la carte testée (émetteur "CSCA-FRANCE", vraisemblablement un certificat
intermédiaire non publié en téléchargement simple) - voir "Bugs trouvés" plus haut. La
vérification d'intégrité/signature CMS elle-même fonctionne sans ce certificat.

## Usage

CLI (texte, sans photo) :

```bash
python3 scripts/read_cnie.py --can 123456 --debug
```

IHM (Tkinter + Pillow pour l'affichage de la photo) :

```bash
pip install pillow   # si pas deja installe
python3 scripts/read_cnie_gui.py
```
