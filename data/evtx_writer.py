"""
Écriture d'un fichier journal Windows .evtx (format binaire « ElfFile »).

Python ne sait que LIRE les .evtx (bibliothèque python-evtx). Pour fabriquer
des journaux Windows SYNTHÉTIQUES (aucune donnée réelle), ce module écrit le
format binaire documenté par Microsoft (MS-EVEN6, « Binary XML ») :

    En-tête du fichier (4 Ko)
    Chunk de 64 Ko
        en-tête du chunk (512 octets)
        enregistrement 1 : en-tête + Binary XML + taille
        enregistrement 2 : ...

Chaque événement est décrit par un MODÈLE (template) XML contenant des
« trous » (substitutions) ; l'enregistrement fournit les valeurs des trous.
C'est exactement ainsi que Windows enregistre ses événements. Le modèle est
écrit une seule fois par chunk puis réutilisé par les événements suivants.

Usage :
    from evtx_writer import EcrivainEvtx
    w = EcrivainEvtx()
    w.ajouter(4625, horodatage, "WIN-SRV01.lab.test", {"TargetUserName": "admin", ...})
    w.enregistrer("data/security.evtx")
"""

import struct
import uuid
import zlib
from datetime import datetime, timezone

# Types de valeurs du Binary XML (MS-EVEN6, section 2.2.13)
T_WSTRING, T_UINT8, T_UINT16, T_UINT32, T_UINT64 = 0x01, 0x04, 0x06, 0x08, 0x0A
T_GUID, T_FILETIME, T_HEX64 = 0x0F, 0x11, 0x15

TAILLE_CHUNK = 0x10000
DEBUT_ENREGISTREMENTS = 0x200

# Fournisseur des événements de sécurité Windows
FOURNISSEUR = "Microsoft-Windows-Security-Auditing"
GUID_FOURNISSEUR = uuid.UUID("54849625-5478-4994-a5ba-3e3b0328c30d")

# Description des événements produits : version, tâche, mot-clé et champs de
# <EventData> DANS L'ORDRE OFFICIEL de Microsoft (documentation des événements
# 4624, 4625 et 4634). L'ordre compte : l'Observateur d'événements remplit le
# message lisible (« An account failed to log on… ») champ par champ, par position.
# Valeur par défaut d'un champ non fourni : celle de DEFAUTS, sinon "-".
EVENEMENTS = {
    4624: {"version": 2, "tache": 12544, "mot_cle": 0x8020000000000000,   # Audit Success - Logon
           "champs": ["SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId",
                      "TargetUserSid", "TargetUserName", "TargetDomainName", "TargetLogonId",
                      "LogonType", "LogonProcessName", "AuthenticationPackageName", "WorkstationName",
                      "LogonGuid", "TransmittedServices", "LmPackageName", "KeyLength", "ProcessId",
                      "ProcessName", "IpAddress", "IpPort", "ImpersonationLevel", "RestrictedAdminMode",
                      "TargetOutboundUserName", "TargetOutboundDomainName", "VirtualAccount",
                      "TargetLinkedLogonId", "ElevatedToken"]},
    4625: {"version": 0, "tache": 12544, "mot_cle": 0x8010000000000000,   # Audit Failure - Logon
           "champs": ["SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId",
                      "TargetUserSid", "TargetUserName", "TargetDomainName", "Status", "FailureReason",
                      "SubStatus", "LogonType", "LogonProcessName", "AuthenticationPackageName",
                      "WorkstationName", "TransmittedServices", "LmPackageName", "KeyLength",
                      "ProcessId", "ProcessName", "IpAddress", "IpPort"]},
    4634: {"version": 0, "tache": 12545, "mot_cle": 0x8020000000000000,   # Audit Success - Logoff
           "champs": ["TargetUserSid", "TargetUserName", "TargetDomainName", "TargetLogonId", "LogonType"]},
}

DEFAUTS = {"SubjectUserSid": "S-1-0-0", "SubjectLogonId": "0x0", "TargetUserSid": "S-1-0-0",
           "TargetLogonId": "0x0", "KeyLength": "0", "ProcessId": "0x0",
           "LogonGuid": "{00000000-0000-0000-0000-000000000000}", "ImpersonationLevel": "%%1833",
           "VirtualAccount": "%%1843", "TargetLinkedLogonId": "0x0", "ElevatedToken": "%%1842"}


# --------------------------------------------------------------------------
# Outils binaires
# --------------------------------------------------------------------------
def filetime(date):
    """datetime -> FILETIME Windows (centaines de ns depuis le 01/01/1601)."""
    epoque = datetime(1601, 1, 1, tzinfo=timezone.utc)
    return int((date - epoque).total_seconds() * 10_000_000)


def _hash_nom(nom):
    """Hachage des noms d'éléments utilisé par Windows (16 bits de poids faible)."""
    h = 0
    for c in nom:
        h = (h * 65599 + ord(c)) & 0xFFFFFFFF
    return h & 0xFFFF


def _chaine_nom(nom):
    """Structure NameString : suivant(4) hash(2) longueur(2) UTF-16 + zéro final."""
    return (struct.pack("<IHH", 0, _hash_nom(nom), len(nom))
            + nom.encode("utf-16-le") + b"\x00\x00")


def _valeur_texte(texte):
    """Jeton Value (0x05) contenant un texte fixe."""
    return b"\x05" + struct.pack("<BH", T_WSTRING, len(texte)) + texte.encode("utf-16-le")


def _substitution(index, type_):
    """Jeton NormalSubstitution (0x0D) : « trou » rempli par l'enregistrement."""
    return b"\x0d" + struct.pack("<HB", index, type_)


# --------------------------------------------------------------------------
# Construction du modèle (template) en Binary XML
# --------------------------------------------------------------------------
class _Modele:
    """Construit le Binary XML d'un modèle ; les offsets sont relatifs au chunk."""

    def __init__(self, debut):
        self.debut = debut          # offset (dans le chunk) du premier octet produit
        self.octets = bytearray()

    def _ici(self):
        return self.debut + len(self.octets)

    def element(self, nom, attributs=(), enfants=()):
        """attributs : [(nom, contenu)] ; enfants : [fonction | contenu].
        Un contenu est un bytes (valeur ou substitution)."""
        o = self.octets
        debut_el = len(o)
        o += bytes([0x41 if attributs else 0x01]) + struct.pack("<H", 0xFFFF)
        pos_taille = len(o)
        o += b"\x00\x00\x00\x00"                       # taille, calculée plus bas
        o += struct.pack("<I", self._ici() + 4)        # le nom suit immédiatement
        o += _chaine_nom(nom)
        if attributs:
            pos_liste = len(o)
            o += b"\x00\x00\x00\x00"
            debut_liste = len(o)
            for i, (nom_attr, contenu) in enumerate(attributs):
                o += b"\x46" if i < len(attributs) - 1 else b"\x06"
                o += struct.pack("<I", self._ici() + 4)
                o += _chaine_nom(nom_attr)
                o += contenu
            struct.pack_into("<I", o, pos_liste, len(o) - debut_liste)
        if enfants:
            o += b"\x02"                               # fin de la balise ouvrante
            for enfant in enfants:
                if callable(enfant):
                    enfant(self)
                else:
                    o += enfant
            o += b"\x04"                               # balise fermante
        else:
            o += b"\x03"                               # élément vide <x/>
        struct.pack_into("<I", o, debut_el + 3, len(o) - (debut_el + 7))


def _modele_evenement(id_evt, debut):
    """Binary XML du modèle d'un événement + liste des types des substitutions."""
    champs = EVENEMENTS[id_evt]["champs"]
    types = [T_GUID, T_UINT16, T_UINT8, T_UINT16, T_HEX64, T_FILETIME, T_UINT64,
             T_UINT32, T_UINT32, T_WSTRING, T_UINT8] + [T_WSTRING] * len(champs)
    m = _Modele(debut)
    m.octets += b"\x0f\x01\x01\x00"                     # début du fragment

    def systeme(m):
        m.element("System", enfants=[
            lambda m: m.element("Provider", [("Name", _valeur_texte(FOURNISSEUR)),
                                             ("Guid", _substitution(0, T_GUID))]),
            lambda m: m.element("EventID", enfants=[_substitution(1, T_UINT16)]),
            lambda m: m.element("Version", enfants=[_substitution(2, T_UINT8)]),
            lambda m: m.element("Level", enfants=[_substitution(10, T_UINT8)]),
            lambda m: m.element("Task", enfants=[_substitution(3, T_UINT16)]),
            lambda m: m.element("Opcode", enfants=[_substitution(10, T_UINT8)]),
            lambda m: m.element("Keywords", enfants=[_substitution(4, T_HEX64)]),
            lambda m: m.element("TimeCreated", [("SystemTime", _substitution(5, T_FILETIME))]),
            lambda m: m.element("EventRecordID", enfants=[_substitution(6, T_UINT64)]),
            lambda m: m.element("Correlation"),
            lambda m: m.element("Execution", [("ProcessID", _substitution(7, T_UINT32)),
                                              ("ThreadID", _substitution(8, T_UINT32))]),
            lambda m: m.element("Channel", enfants=[_valeur_texte("Security")]),
            lambda m: m.element("Computer", enfants=[_substitution(9, T_WSTRING)]),
            lambda m: m.element("Security"),
        ])

    def donnees(m):
        m.element("EventData", enfants=[
            (lambda m, i=i, nom=nom: m.element("Data", [("Name", _valeur_texte(nom))],
                                               [_substitution(11 + i, T_WSTRING)]))
            for i, nom in enumerate(champs)
        ])

    m.element("Event", [("xmlns", _valeur_texte("http://schemas.microsoft.com/win/2004/08/events/event"))],
              [systeme, donnees])
    m.octets += b"\x00"                                 # fin du fragment
    return bytes(m.octets), types


def _encoder(type_, valeur):
    """Encode la valeur d'une substitution selon son type."""
    if type_ == T_WSTRING:
        return str(valeur).encode("utf-16-le") + b"\x00\x00"
    if type_ == T_GUID:
        return valeur.bytes_le
    formats = {T_UINT8: "<B", T_UINT16: "<H", T_UINT32: "<I", T_UINT64: "<Q",
               T_FILETIME: "<Q", T_HEX64: "<Q"}
    return struct.pack(formats[type_], valeur)


# --------------------------------------------------------------------------
# Écrivain de fichier
# --------------------------------------------------------------------------
class EcrivainEvtx:
    """Accumule des événements puis écrit un fichier .evtx valide."""

    def __init__(self):
        self.evenements = []

    def ajouter(self, id_evt, horodatage, ordinateur, donnees, pid=652, tid=4180):
        """Ajoute un événement 4624, 4625 ou 4634. donnees : {champ: valeur}."""
        if id_evt not in EVENEMENTS:
            raise ValueError(f"Événement non pris en charge : {id_evt}")
        self.evenements.append((id_evt, horodatage, ordinateur, donnees, pid, tid))

    def _enregistrement(self, numero, offset, evt, modeles):
        """Construit un enregistrement placé à `offset` dans le chunk."""
        id_evt, horodatage, ordinateur, donnees, pid, tid = evt
        info = EVENEMENTS[id_evt]
        binxml = bytearray(b"\x0f\x01\x01\x00")          # début du fragment
        guid = uuid.UUID(int=(id_evt << 96) | 0x5079_4875_6E74_6572)  # GUID fixe par type d'événement
        id_modele = struct.unpack("<I", guid.bytes_le[:4])[0]          # = début du GUID
        if id_evt in modeles:                            # modèle déjà écrit dans ce chunk : référence
            offset_modele, types = modeles[id_evt]
            binxml += b"\x0c\x01" + struct.pack("<II", id_modele, offset_modele)
        else:                                            # première fois : modèle écrit juste ici
            offset_modele = offset + 24 + len(binxml) + 10
            corps, types = _modele_evenement(id_evt, offset_modele + 24)
            binxml += b"\x0c\x01" + struct.pack("<II", id_modele, offset_modele)
            binxml += struct.pack("<I", 0) + guid.bytes_le + struct.pack("<I", len(corps)) + corps
            modeles[id_evt] = (offset_modele, types)

        valeurs = [GUID_FOURNISSEUR, id_evt, info["version"], info["tache"], info["mot_cle"],
                   filetime(horodatage), numero, pid, tid, ordinateur, 0]
        valeurs += [donnees.get(champ, DEFAUTS.get(champ, "-")) for champ in info["champs"]]
        encodees = [_encoder(t, v) for t, v in zip(types, valeurs)]
        binxml += struct.pack("<I", len(encodees))
        for t, e in zip(types, encodees):
            binxml += struct.pack("<HBB", len(e), t, 0)
        for e in encodees:
            binxml += e
        binxml += b"\x00"                                # fin du fragment (obligatoire pour Windows)

        taille = 24 + len(binxml) + 4
        bourrage = (-taille) % 8                          # enregistrements alignés sur 8 octets
        taille += bourrage
        return (struct.pack("<IIQQ", 0x00002A2A, taille, numero, filetime(horodatage))
                + bytes(binxml) + b"\x00" * bourrage + struct.pack("<I", taille))

    def _chunk(self, evenements, premier_numero):
        chunk = bytearray(TAILLE_CHUNK)
        offset, modeles, dernier_offset = DEBUT_ENREGISTREMENTS, {}, DEBUT_ENREGISTREMENTS
        numero = premier_numero
        utilises = 0
        for evt in evenements:
            enr = self._enregistrement(numero, offset, evt, modeles)
            if offset + len(enr) > TAILLE_CHUNK:       # chunk plein : la suite ira dans le suivant
                if utilises == 0:
                    raise ValueError("événement trop grand pour un chunk")
                break
            utilises += 1
            chunk[offset:offset + len(enr)] = enr
            dernier_offset, offset, numero = offset, offset + len(enr), numero + 1
        dernier = numero - 1
        # table des modèles (aide à la lecture) : un modèle par case
        for i, (offset_modele, _) in enumerate(modeles.values()):
            struct.pack_into("<I", chunk, 0x180 + 4 * i, offset_modele)
        chunk[0:8] = b"ElfChnk\x00"
        struct.pack_into("<QQQQIIII", chunk, 8, premier_numero, dernier, premier_numero, dernier,
                         0x80, dernier_offset, offset,
                         zlib.crc32(chunk[DEBUT_ENREGISTREMENTS:offset]))
        struct.pack_into("<I", chunk, 120, 0)
        struct.pack_into("<I", chunk, 124, zlib.crc32(bytes(chunk[0:120]) + bytes(chunk[128:512])))
        return bytes(chunk), utilises

    def enregistrer(self, chemin):
        """Écrit le fichier .evtx (événements triés par heure)."""
        evts = sorted(self.evenements, key=lambda e: e[1])
        chunks, numero = [], 1
        reste = evts
        while reste:                                      # remplir chaque chunk de 64 Ko au maximum
            chunk, utilises = self._chunk(reste, numero)
            chunks.append(chunk)
            numero += utilises
            reste = reste[utilises:]
        entete = bytearray(4096)
        entete[0:8] = b"ElfFile\x00"
        struct.pack_into("<QQQIHHHH", entete, 8, 0, max(len(chunks) - 1, 0), numero,
                         0x80, 1, 3, 0x1000, len(chunks))
        struct.pack_into("<I", entete, 120, 0)            # fichier « propre »
        struct.pack_into("<I", entete, 124, zlib.crc32(bytes(entete[0:120])))
        with open(chemin, "wb") as f:
            f.write(bytes(entete) + b"".join(chunks))
        return len(evts)
