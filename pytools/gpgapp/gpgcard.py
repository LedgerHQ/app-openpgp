# *****************************************************************************
#   Ledger App OpenPGP.
#   (c) 2024 Ledger SAS.
#
#  Licensed under the Apache License, Version 2.0 (the "License");
#  you may not use this file except in compliance with the License.
#  You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
#  Unless required by applicable law or agreed to in writing, software
#  distributed under the License is distributed on an "AS IS" BASIS,
#  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#  See the License for the specific language governing permissions and
#  limitations under the License.
# *****************************************************************************

import base64
import binascii
import json
import os
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from hashlib import pbkdf2_hmac, sha1

# pylint: disable=import-error
from Crypto.Cipher import AES
from Crypto.PublicKey.RSA import construct
from Crypto.Random import get_random_bytes
from ledgercomm import Transport  # type: ignore
from ledgercomm.interfaces.hid_device import HID  # type: ignore
from ledgercomm.transport import TransportType  # type: ignore

# pylint: enable=import-error
from gpgapp.fingerprint import key_fingerprint
from gpgapp.gpgcmd import (  # type: ignore
    KEY_OPERATIONS,
    KEY_TEMPLATES,
    USER_SALUTATION,
    DataObject,
    ErrorCodes,
    KeyTypes,
    PassWord,
    PubkeyAlgo,
)

APDU_MAX_SIZE: int = 0xFE
# Pause after a key generation, before the next command, for the device to settle
KEY_GENERATION_SETTLE_S: float = 2.0
# P2 of GEN ASYM KEY in SEED mode: legacy derivation of app 2.x, and current derivation
SEED_MODE_LEGACY: int = 0x01
SEED_MODE_V2: int = 0x02
APDU_CHAINING_MODE: int = 0x10
# Bounds of a response received through GET RESPONSE
RESPONSE_MAX_SIZE: int = 0x4000
RESPONSE_MAX_CHUNKS: int = 64
# Reader name standing for the only connected Ledger device
DEFAULT_READER: str = "Ledger"
# OpenPGP AID: RID and application, then version, manufacturer, serial and RFU
AID_LENGTH: int = 16
AID_PREFIX: bytes = bytes.fromhex("D27600012401")
AID_VERSION_MAJOR: int = 3
AID_MANUFACTURER: bytes = bytes.fromhex("2C97")
# Key attributes the app accepts: RSA with a supported modulus size, or ECDH, ECDSA and
# EdDSA with the OID of a curve the algorithm works on
KEY_ATTRIBUTES_MAX_SIZE: int = 12
RSA_MODULUS_SIZES: tuple[int, ...] = (2048, 3072, 4096)
ECC_CURVE_OIDS: dict[int, tuple[str, ...]] = {
    PubkeyAlgo.ECDH: ("2a8648ce3d030107", "2b8104000a", "2b060104019755010501"),
    PubkeyAlgo.ECDSA: ("2a8648ce3d030107", "2b8104000a"),
    PubkeyAlgo.EDDSA: ("2b06010401da470f01",),
}


def _valid_key_attributes(attribute: bytes) -> bool:
    if not attribute or len(attribute) > KEY_ATTRIBUTES_MAX_SIZE:
        return False
    if attribute[0] == PubkeyAlgo.RSA:
        return len(attribute) >= 3 and int.from_bytes(attribute[1:3], "big") in RSA_MODULUS_SIZES
    return attribute[1:].hex() in ECC_CURVE_OIDS.get(attribute[0], ())


class _HIDTransport(Transport):
    """Transport bound to a given HID device path"""

    def __init__(self, path: bytes) -> None:  # pylint: disable=super-init-not-called
        self.interface = TransportType.HID
        self.com = HID()
        self.com.path = path
        self.com.open()


def _hid_path(reader: str) -> bytes:
    """Select the HID path of the reader

    Args:
        reader (str): HID path of the device, or DEFAULT_READER for the only connected Ledger device

    Returns:
        HID path of the device
    """

    try:
        paths = sorted(set(HID.enumerate_devices()))
    except AssertionError as err:
        raise GPGCardExcpetion(ErrorCodes.ERR_INTERNAL, "No Ledger device found") from err
    names = ", ".join(f"'{p.decode()}'" for p in paths)
    if reader == DEFAULT_READER:
        if len(paths) != 1:
            raise GPGCardExcpetion(ErrorCodes.ERR_INTERNAL, f"Several Ledger devices found, select one with --reader: {names}")
        return paths[0]
    for path in paths:
        if path.decode() == reader:
            return path
    raise GPGCardExcpetion(ErrorCodes.ERR_INTERNAL, f"Reader '{reader}' not found, available: {names}")


class GPGCardExcpetion(Exception):
    """Exception handler.

    Attributes:
        code    (int): Error code
        message (str): Error message
    """

    def __init__(self, code, message):
        self.code = code
        self.message = message
        super().__init__(self.message)


# Encrypted backup file format: version(1) || salt(16) || nonce(12) || ciphertext || tag(16)
# First byte of an unencrypted backup is '{' (0x7B); 0x01 is unambiguously the encrypted format.
# KDF: PBKDF2-SHA256, 600 000 iterations — matches the WUI (Web Crypto API).
_BACKUP_ENC_VERSION = b"\x01"
_PBKDF2_ITER = 600_000
_SALT_LEN = 16
_NONCE_LEN = 12
_KEY_LEN = 32  # AES-256-GCM


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    return pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, _PBKDF2_ITER, dklen=_KEY_LEN)


def _encrypt_backup(data: bytes, passphrase: str) -> bytes:
    salt = get_random_bytes(_SALT_LEN)
    nonce = get_random_bytes(_NONCE_LEN)
    cipher = AES.new(_derive_key(passphrase, salt), AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return _BACKUP_ENC_VERSION + salt + nonce + ciphertext + tag


def _decrypt_backup(data: bytes, passphrase: str) -> bytes:
    min_len = 1 + _SALT_LEN + _NONCE_LEN + 16
    if len(data) < min_len:
        raise GPGCardExcpetion(0, "Encrypted backup file is truncated")
    off = 1  # skip version byte
    salt = data[off : off + _SALT_LEN]
    off += _SALT_LEN
    nonce = data[off : off + _NONCE_LEN]
    off += _NONCE_LEN
    ciphertext = data[off:-16]
    tag = data[-16:]
    cipher = AES.new(_derive_key(passphrase, salt), AES.MODE_GCM, nonce=nonce)
    try:
        return cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError as e:
        raise GPGCardExcpetion(0, "Backup decryption failed (wrong passphrase or corrupted file)") from e


@dataclass
class KeyInfo:
    """Key description information"""

    attribute: bytes = b""
    fingerprint: bytes = b""
    ca_fingerprint: bytes = b""
    cert: bytes = b""
    date: datetime = datetime.min
    uif: int = 0
    key: bytes = b""

    def reset(self):
        """Reset the data to the initial value"""

        self.attribute = b""
        self.fingerprint = b""
        self.ca_fingerprint = b""
        self.cert = b""
        self.date = datetime.min
        self.uif = 0
        self.key = b""


@dataclass
class CardInfo:
    """Card description information"""

    # token info
    AID: str = ""
    ext_length: bytes = b""
    ext_capabilities: bytes = b""
    histo_bytes: bytes = b""
    PW_status: bytes = b""
    hw_features: int = 0

    # user info
    name: str = ""
    login: str = ""
    url: str = ""
    lang: str = ""
    salutation: str = ""

    # keys info
    rsa_pub_exp: int = 0
    digital_counter: int = 0

    sig: KeyInfo = field(default_factory=KeyInfo)
    dec: KeyInfo = field(default_factory=KeyInfo)
    aut: KeyInfo = field(default_factory=KeyInfo)

    # private info
    private_01: bytes = b""
    private_02: bytes = b""
    private_03: bytes = b""
    private_04: bytes = b""

    def reset(self):
        """Reset the data to the initial value"""

        # token info
        self.AID = ""
        self.ext_length = b""
        self.ext_capabilities = b""
        self.histo_bytes = b""
        self.PW_status = b""

        # user info
        self.name = ""
        self.login = ""
        self.url = ""
        self.lang = ""
        self.salutation = ""

        # keys info
        self.rsa_pub_exp = 0
        self.digital_counter = 0

        self.sig.reset()
        self.dec.reset()
        self.aut.reset()

        # private info
        self.private_01 = b""
        self.private_02 = b""
        self.private_03 = b""
        self.private_04 = b""


class GPGCard:
    def __init__(self) -> None:
        self.log: bool = False
        self.transport: Transport = None
        self.slot_current: bytes = b"\x00"
        self.slot_config: bytes = bytes(3)
        self.data: CardInfo = CardInfo()
        self.data.reset()
        self._last_sent_was_key_read: bool = False

    def connect(self, device: str) -> None:
        """Connect to the selected Reader

        Args:
            device (str): Reader device name
        """

        if device == "speculos":
            self.transport = Transport("tcp", server="127.0.0.1", port=9999, debug=False)
        else:
            self.transport = _HIDTransport(_hid_path(device))
        print("")
        # no PIN is sent before the OpenPGP application answers its selection
        _, sw = self.select()
        if sw != ErrorCodes.ERR_SUCCESS:
            raise GPGCardExcpetion(sw, "OpenPGP application not selected")
        aid = self._read_data(DataObject.DO_AID)
        if len(aid) != AID_LENGTH or aid[0:6] != AID_PREFIX or aid[6] != AID_VERSION_MAJOR or aid[8:10] != AID_MANUFACTURER:
            raise GPGCardExcpetion(ErrorCodes.ERR_INTERNAL, f"Unexpected OpenPGP application identifier {aid.hex()}")

    def logout(self) -> None:
        """Clear PW1/PW2/PW3 verification state on the card.

        Sends VERIFY with P1=0xFF for each password role, which instructs
        the firmware to reset that role's verified flag without checking any
        PIN value.  Must be called before closing the transport so that a
        subsequent process cannot reuse residual authorization.
        """
        errors = []
        for pw in (PassWord.PW1, PassWord.PW2, PassWord.PW3):
            apdu = bytes([0x00, 0x20, 0xFF, int(pw), 0x00])
            try:
                _, sw = self._exchange(apdu)
            except Exception:
                sw = 0
            if sw != ErrorCodes.ERR_SUCCESS:
                errors.append((pw, sw))
        if errors:
            raise GPGCardExcpetion(errors[0][1], "Failed to clear PIN session")

    def disconnect(self):
        """Connect from the selected Reader"""

        self.transport.close()

    def close(self) -> bool:
        """Clear the PIN session on the card, then disconnect, whatever fails

        Returns:
            True when the PIN session of every role is cleared
        """

        cleared = False
        try:
            self.logout()
            cleared = True
        except Exception:
            pass
        finally:
            try:
                self.disconnect()
            except Exception:
                pass
        return cleared

    ############### LOG interface ###############
    def log_apdu(self, log: bool) -> None:
        """Control APDU debugging display

        Args:
            log (bool): Activate or not the debug print
        """

        self.log = log

    def add_log(self, mode: str, data: bytes, sw: int = 0) -> None:
        """Print APDU content

        Args:
            mode (str):   Indicate the Send or Recv information
            data (bytes): APDU content
            sw (int):     Returned Status
        """

        if self.log:
            # Redact APDUs that carry PINs or key material to avoid
            # leaking secrets into terminal output or CI logs.
            # INS bytes covered: VERIFY (0x20), CHANGE REFERENCE DATA (0x24),
            # RESET RETRY COUNTER (0x2C), PUT DATA (0xDA).
            _SENSITIVE_INS = {0x20, 0x24, 0x2C, 0xDA}
            # GET DATA / GET NEXT DATA of the key blobs and of the private DOs
            # return secrets, until the last GET RESPONSE chunk
            _SENSITIVE_DOS = {0x00B6, 0x00A4, 0x00B8, 0x0101, 0x0102, 0x0103, 0x0104}
            _GET_DATA_INS = {0xCA, 0xCC}
            _GET_RESPONSE_INS = 0xC0
            if mode == "send":
                if len(data) > 1 and data[1] in _SENSITIVE_INS:
                    print(f"{mode}: [REDACTED SENSITIVE APDU ins={data[1]:02x}]")
                    return
                if len(data) > 1 and data[1] != _GET_RESPONSE_INS:
                    self._last_sent_was_key_read = (
                        len(data) >= 4 and data[1] in _GET_DATA_INS and ((data[2] << 8) | data[3]) in _SENSITIVE_DOS
                    )
            elif mode == "recv":
                if self._last_sent_was_key_read:
                    if (sw >> 8) != ErrorCodes.ERR_SW1_VALID:
                        self._last_sent_was_key_read = False
                    print(f"{mode}: [REDACTED SENSITIVE DATA sw={sw:04x}]")
                    return
            sw_code = f" ({sw:04x})" if mode == "recv" else ""
            print(f"{mode}:{sw_code} {''.join([f'{b:02x}' for b in data])}")

    ############### CARD interface ###############
    def select(self):
        """Send SELECT APDU command"""

        apdu = binascii.unhexlify(b"00A4040006D27600012401")
        return self._exchange(apdu)

    def activate(self):
        """Send ACTIVATE APDU command"""

        apdu = binascii.unhexlify(b"00440000")
        return self._exchange(apdu)

    def terminate(self):
        """Send TERMINATE APDU command"""

        apdu = binascii.unhexlify(b"00E60000")
        return self._exchange(apdu)

    def get_log(self):
        """Send GET_LOG APDU command"""

        apdu = binascii.unhexlify(b"00040000")
        return self._exchange(apdu)

    ############### API interfaces ###############
    def get_all(self, secrets: bool = False, keys: bool = True) -> None:
        """Retrieve the Data Object values from the Card

        Args:
            secrets (bool): Also read the private DOs and the key backup blobs, for a backup
            keys (bool): With secrets, read the key backup blobs; False leaves them empty
        """

        self.data.reset()
        data: bytes | None = b""
        b_data: bytes = b""
        s_data: str = ""

        self.slot_current = self._read_data(DataObject.CMD_SLOT_CUR)
        self.slot_config = self._read_data(DataObject.CMD_SLOT_CFG)

        self.data.AID = self._read_data(DataObject.DO_AID).hex().upper()
        self.data.login = self._read_data(DataObject.DO_LOGIN).decode("utf-8")
        self.data.url = self._read_data(DataObject.DO_URL).decode("utf-8")
        self.data.histo_bytes = self._read_data(DataObject.DO_HIST)
        data = self._read_data(DataObject.DO_GEN_FEATURES)
        if data:
            self.data.hw_features = data[0]

        data = self._read_data(DataObject.DO_CARDHOLDER_DATA)
        tags = self._decode_tlv(data)
        if DataObject.DO_CARD_NAME in tags:
            self.data.name = tags[DataObject.DO_CARD_NAME].decode("utf-8")
        if DataObject.DO_CARD_SALUTATION in tags:
            s_data = tags[DataObject.DO_CARD_SALUTATION].decode("utf-8")
            for k, v in USER_SALUTATION.items():
                if v == s_data:
                    self.data.salutation = k
                    break

        if DataObject.DO_CARD_LANG in tags:
            self.data.lang = tags[DataObject.DO_CARD_LANG].decode("utf-8")

        data = self._read_data(DataObject.DO_APP_DATA)
        tags = self._decode_tlv(data)
        if DataObject.DO_EXT_LEN in tags:
            self.data.ext_length = tags[DataObject.DO_EXT_LEN]
        if DataObject.DO_DISCRET_DATA in tags:
            b_data = tags[DataObject.DO_DISCRET_DATA]
            tags = self._decode_tlv(b_data)
            if DataObject.DO_EXT_CAP in tags:
                self.data.ext_capabilities = tags[DataObject.DO_EXT_CAP]
            if DataObject.DO_SIG_ATTR in tags:
                self.data.sig.attribute = tags[DataObject.DO_SIG_ATTR]
            if DataObject.DO_DEC_ATTR in tags:
                self.data.dec.attribute = tags[DataObject.DO_DEC_ATTR]
            if DataObject.DO_AUT_ATTR in tags:
                self.data.aut.attribute = tags[DataObject.DO_AUT_ATTR]
            if DataObject.DO_PW_STATUS in tags:
                self.data.PW_status = tags[DataObject.DO_PW_STATUS]

            data = tags.get(DataObject.DO_FINGERPRINTS)
            if data:
                self.data.sig.fingerprint = data[0:20]
                self.data.dec.fingerprint = data[20:40]
                self.data.aut.fingerprint = data[40:60]
            data = tags.get(DataObject.DO_CA_FINGERPRINTS)
            if data:
                self.data.sig.ca_fingerprint = data[0:20]
                self.data.dec.ca_fingerprint = data[20:40]
                self.data.aut.ca_fingerprint = data[40:60]
            data = tags.get(DataObject.DO_KEY_DATES)
            if data:
                dates = tags[DataObject.DO_KEY_DATES]
                self._conv_date_from_bytes(KeyTypes.KEY_SIG, dates[0:4])
                self._conv_date_from_bytes(KeyTypes.KEY_DEC, dates[4:8])
                self._conv_date_from_bytes(KeyTypes.KEY_AUT, dates[8:12])

        data = self._read_data(DataObject.CMD_RSA_EXP)
        self.data.rsa_pub_exp = self._get_int(data, 4)
        for occurrence, slot in enumerate((self.data.aut, self.data.dec, self.data.sig)):
            if self._select_cert(occurrence):
                slot.cert = self._read_data(DataObject.DO_CERT)
            else:
                slot.cert = self._read_data(DataObject.DO_CERT, occurrence > 0)

        self.data.sig.uif = int(self._read_data(DataObject.DO_UIF_SIG)[0])
        self.data.dec.uif = int(self._read_data(DataObject.DO_UIF_DEC)[0])
        self.data.aut.uif = int(self._read_data(DataObject.DO_UIF_AUT)[0])

        data = self._read_data(DataObject.DO_SEC_TEMPL)
        tags = self._decode_tlv(data)
        if DataObject.DO_SIG_COUNT in tags:
            b_data = tags[DataObject.DO_SIG_COUNT]
            self.data.digital_counter = self._get_int(b_data, 3)

        if not secrets:
            return

        if self.data.ext_capabilities[0] & 0x08:
            self.data.private_01 = self._read_data(DataObject.DO_PRIVATE_01)
            self.data.private_02 = self._read_data(DataObject.DO_PRIVATE_02)
            self.data.private_03 = self._read_data(DataObject.DO_PRIVATE_03)
            self.data.private_04 = self._read_data(DataObject.DO_PRIVATE_04)

        if not keys:
            return

        self.data.sig.key = self._read_data(DataObject.DO_SIG_KEY, missing=(ErrorCodes.ERR_COND_OF_USE_NOT_SATISFIED,))
        self.data.dec.key = self._read_data(DataObject.DO_DEC_KEY, missing=(ErrorCodes.ERR_COND_OF_USE_NOT_SATISFIED,))
        self.data.aut.key = self._read_data(DataObject.DO_AUT_KEY, missing=(ErrorCodes.ERR_COND_OF_USE_NOT_SATISFIED,))

    def backup(self, file_name: str, passphrase: str | None = None, keys: bool = True) -> None:
        """Backup data to backup file.

        Args:
            file_name (str): Backup filename
            passphrase (str | None): If provided, the file is encrypted with AES-256-GCM.
            keys (bool): False leaves the key blobs out; the keys are then restored from the device seed.
        """

        def _b64(b: bytes) -> str:
            return base64.b64encode(b).decode("ascii")

        def _key_slot(slot) -> dict:
            return {
                "key": _b64(slot.key),
                "uif": slot.uif,
                "attribute": _b64(slot.attribute),
                "date": str(slot.date),
                "fingerprint": _b64(slot.fingerprint),
                "ca_fingerprint": _b64(slot.ca_fingerprint),
                # "cert" is kept for older tools, which cannot hold binary certificates
                "cert": slot.cert.decode("utf-8", errors="replace"),
                "cert_b64": _b64(slot.cert),
            }

        self.get_all(secrets=True, keys=keys)
        payload = {
            "version": 1,
            "AID": self.data.AID,
            "PW_status": _b64(self.data.PW_status),
            "rsa_pub_exp": self.data.rsa_pub_exp,
            "digital_counter": self.data.digital_counter,
            "private_01": _b64(self.data.private_01),
            "private_02": _b64(self.data.private_02),
            "private_03": _b64(self.data.private_03),
            "private_04": _b64(self.data.private_04),
            "name": self.data.name,
            "login": self.data.login,
            "salutation": self.data.salutation,
            "url": self.data.url,
            "lang": self.data.lang,
            "sig": _key_slot(self.data.sig),
            "dec": _key_slot(self.data.dec),
            "aut": _key_slot(self.data.aut),
        }
        # The private DOs and key blobs are only kept in memory until the file is written
        self.data.reset()
        raw = json.dumps(payload, indent=2).encode("utf-8")
        del payload
        if passphrase is not None:
            raw = _encrypt_backup(raw, passphrase)
        # never reuse an existing path, nor follow a link created in its place
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(file_name, flags, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(raw)

    def restore(self, file_name: str, passphrase: str | None = None, seed_key: bool = False) -> None:
        """Restore data from backup file.

        Args:
            file_name (str): Backup filename
            passphrase (str | None): Required when the file was encrypted with --file-passphrase.
            seed_key (bool): When True, skip writing key blobs; caller must invoke seed_key()
                             afterwards to regenerate keys from the device seed.
        """

        def _fromb64(s: str) -> bytes:
            return base64.b64decode(s)

        with open(file_name, "rb") as f:
            raw = f.read()

        if raw[:1] == _BACKUP_ENC_VERSION:
            if passphrase is None:
                raise GPGCardExcpetion(0, "Backup file is encrypted; provide --file-passphrase")
            raw = _decrypt_backup(raw, passphrase)

        payload = json.loads(raw.decode("utf-8"))

        self.data.AID = payload["AID"]
        self.data.PW_status = _fromb64(payload["PW_status"])
        self.data.rsa_pub_exp = int(payload["rsa_pub_exp"])
        self.data.digital_counter = int(payload["digital_counter"])
        self.data.private_01 = _fromb64(payload["private_01"])
        self.data.private_02 = _fromb64(payload["private_02"])
        self.data.private_03 = _fromb64(payload["private_03"])
        self.data.private_04 = _fromb64(payload["private_04"])
        self.data.name = payload["name"]
        self.data.login = payload["login"]
        self.data.salutation = payload["salutation"]
        self.data.url = payload["url"]
        self.data.lang = payload["lang"]
        for slot_name in ("sig", "dec", "aut"):
            raw = payload[slot_name]
            slot = getattr(self.data, slot_name)
            slot.key = _fromb64(raw["key"])
            slot.uif = int(raw["uif"])
            slot.attribute = _fromb64(raw["attribute"])
            slot.date = datetime.strptime(raw["date"], "%Y-%m-%d %H:%M:%S")
            slot.fingerprint = _fromb64(raw["fingerprint"])
            slot.ca_fingerprint = _fromb64(raw["ca_fingerprint"])
            slot.cert = _fromb64(raw["cert_b64"]) if "cert_b64" in raw else raw["cert"].encode("utf-8")
            if not _valid_key_attributes(slot.attribute):
                raise GPGCardExcpetion(
                    ErrorCodes.ERR_INTERNAL,
                    f"Backup holds invalid {slot_name} key attributes; nothing restored",
                )

        if not seed_key:
            for slot_name in ("sig", "dec", "aut"):
                slot = getattr(self.data, slot_name)
                if not slot.key and len(slot.fingerprint) == 20 and any(slot.fingerprint):
                    raise GPGCardExcpetion(
                        ErrorCodes.ERR_INTERNAL,
                        f"Backup holds no {slot_name} key blob; restore with --seed-key. Nothing restored",
                    )

        def _put(tag: DataObject, value: bytes) -> None:
            sw = self._put_data(tag, value)
            if sw != ErrorCodes.ERR_SUCCESS:
                raise GPGCardExcpetion(
                    sw,
                    f"{tag.name} rejected by the card ({sw:04x}); the card may be partially restored:"
                    " reset the app and restore again",
                )

        _put(DataObject.DO_AID, bytes.fromhex(self.data.AID[20:28]))
        _put(DataObject.DO_PW_STATUS, self.data.PW_status)

        _put(DataObject.DO_PRIVATE_01, self.data.private_01)
        _put(DataObject.DO_PRIVATE_02, self.data.private_02)
        _put(DataObject.DO_PRIVATE_03, self.data.private_03)
        _put(DataObject.DO_PRIVATE_04, self.data.private_04)

        _put(DataObject.DO_CARD_NAME, self.data.name.encode("utf-8"))
        _put(DataObject.DO_LOGIN, self.data.login.encode("utf-8"))
        _put(DataObject.DO_CARD_LANG, self.data.lang.encode("utf-8"))
        _put(DataObject.DO_URL, self.data.url.encode("utf-8"))
        if len(self.data.salutation) == 0:
            _put(DataObject.DO_CARD_SALUTATION, b"\x30")
        else:
            # The salutation DO (ISO 5218) holds an ASCII digit ("1"/"2"), as
            # written by set_salutation(); fromhex() here would raise.
            _put(
                DataObject.DO_CARD_SALUTATION,
                USER_SALUTATION[self.data.salutation].encode("utf-8"),
            )

        _put(DataObject.DO_SIG_ATTR, self.data.sig.attribute)
        _put(DataObject.DO_DEC_ATTR, self.data.dec.attribute)
        _put(DataObject.DO_AUT_ATTR, self.data.aut.attribute)

        _put(DataObject.DO_UIF_SIG, self.data.sig.uif.to_bytes(2, "little"))
        _put(DataObject.DO_UIF_DEC, self.data.dec.uif.to_bytes(2, "little"))
        _put(DataObject.DO_UIF_AUT, self.data.aut.uif.to_bytes(2, "little"))

        # The digital signature counter (DO 0x93) is read-only on the card (no
        # write access path in the firmware): kept in the backup for reference
        # but not written back here.
        _put(DataObject.CMD_RSA_EXP, self.data.rsa_pub_exp.to_bytes(4, "little"))

        for occurrence, slot in enumerate((self.data.aut, self.data.dec, self.data.sig)):
            self._select_cert(occurrence)
            _put(DataObject.DO_CERT, slot.cert)

        _put(DataObject.DO_CA_FINGERPRINT_WR_SIG, self.data.sig.ca_fingerprint)
        _put(DataObject.DO_FINGERPRINT_WR_SIG, self.data.sig.fingerprint)
        date = str(self.data.sig.date)
        dt = datetime.strptime(date, "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)
        bdate = int(dt.timestamp()).to_bytes(4, "big")
        _put(DataObject.DO_DATES_WR_SIG, bdate)
        if not seed_key and self.data.sig.key:
            _put(DataObject.DO_SIG_KEY, self.data.sig.key)
            self._check_restored_key("SIG", self.data.sig, DataObject.DO_SIG_KEY)

        _put(DataObject.DO_CA_FINGERPRINT_WR_DEC, self.data.dec.ca_fingerprint)
        _put(DataObject.DO_FINGERPRINT_WR_DEC, self.data.dec.fingerprint)
        date = str(self.data.dec.date)
        dt = datetime.strptime(date, "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)
        bdate = int(dt.timestamp()).to_bytes(4, "big")
        _put(DataObject.DO_DATES_WR_DEC, bdate)
        if not seed_key and self.data.dec.key:
            _put(DataObject.DO_DEC_KEY, self.data.dec.key)
            self._check_restored_key("DEC", self.data.dec, DataObject.DO_DEC_KEY)

        _put(DataObject.DO_CA_FINGERPRINT_WR_AUT, self.data.aut.ca_fingerprint)
        _put(DataObject.DO_FINGERPRINT_WR_AUT, self.data.aut.fingerprint)
        date = str(self.data.aut.date)
        dt = datetime.strptime(date, "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)
        bdate = int(dt.timestamp()).to_bytes(4, "big")
        _put(DataObject.DO_DATES_WR_AUT, bdate)
        if not seed_key and self.data.aut.key:
            _put(DataObject.DO_AUT_KEY, self.data.aut.key)
            self._check_restored_key("AUT", self.data.aut, DataObject.DO_AUT_KEY)

    def _check_restored_key(self, name: str, slot: KeyInfo, key_tag: int) -> None:
        """Check that a key restored from its backup blob has the backup fingerprint

        Args:
            name (str):     Key name, for the error message
            slot (KeyInfo): Restored key information
            key_tag (int):  Restored key
        """

        if len(slot.fingerprint) != 20 or not any(slot.fingerprint):
            return
        pubkey = self._asym_key_pair(KEY_OPERATIONS["Read"], key_tag)
        date = int(slot.date.replace(tzinfo=UTC).timestamp())
        if key_fingerprint(slot.attribute, pubkey, date) != slot.fingerprint:
            raise GPGCardExcpetion(
                ErrorCodes.ERR_INTERNAL,
                f"{name} key does not match the backup fingerprint; the card may be partially restored:"
                " reset the app and restore again",
            )

    def export_pub_key(self, pubkey: dict, file_name: str) -> None:
        """Export a Public key to file

        Args:
            pubkey (dict): Public key parameters
            file_name (str): Backup filename
        """

        key_id = pubkey.get("ID", "")

        # RSA key export
        if key_id.startswith("RSA"):
            modulus = bytearray.fromhex(pubkey["Modulus"])
            exponent = bytearray.fromhex(pubkey["Pub Exp"][2:])
            key = construct((int.from_bytes(modulus, "big"), int.from_bytes(exponent, "big")))
            public_key = key.publickey().export_key()
            with open(file_name, mode="wb", encoding="utf-8") as f:
                f.write(public_key)

        # ECDSA, ECDH, EDDSA key export
        elif key_id in ["ECDSA", "ECDH", "EDDSA"]:
            # For elliptic curve keys, export OID and public point in OpenPGP format
            # The exact format depends on the curve and key type
            with open(file_name, mode="w", encoding="utf-8") as f:
                f.write(f"Key Type: {key_id}\n")
                if "oid" in pubkey:
                    f.write(f"OID: {pubkey['oid']}\n")
                if "Fingerprint" in pubkey:
                    f.write(f"Fingerprint: {pubkey['Fingerprint']}\n")
                if "Creation date" in pubkey:
                    f.write(f"Creation date: {pubkey['Creation date']}\n")
                # Additional fields that might be present
                for key, value in pubkey.items():
                    if key not in ["ID", "oid", "Fingerprint", "Creation date"]:
                        f.write(f"{key}: {value}\n")

        else:
            raise GPGCardExcpetion(ErrorCodes.ERR_INTERNAL, f"Unsupported key type for export: {key_id}")

    def seed_key(self, derivation: int = SEED_MODE_V2) -> None:
        """Regenerate keys from the device seed

        Args:
            derivation (int): GEN ASYM KEY P2, SEED_MODE_V2 or SEED_MODE_LEGACY
        """

        for key, name in (
            (DataObject.DO_SIG_KEY, "SIG"),
            (DataObject.DO_DEC_KEY, "DEC"),
            (DataObject.DO_AUT_KEY, "AUT"),
        ):
            apdu = bytes.fromhex(f"004780{derivation:02x}02{key:02x}00")
            _, sw = self._generate_key(apdu)
            if sw != ErrorCodes.ERR_SUCCESS:
                raise GPGCardExcpetion(sw, f"{name} key generation failed, check seed mode is ON and PIN is verified")

    def restore_seed_keys(self) -> None:
        """Regenerate the restored keys from the device seed, checking the backup fingerprints

        Each key the backup holds is generated with the current derivation, then with the
        legacy one of app 2.x, until it matches its fingerprint; the derivation of a matching key
        is tried first for the next ones. A key matching no derivation is erased, and has its
        fingerprint and date cleared.
        """

        derivations = (SEED_MODE_V2, SEED_MODE_LEGACY)
        failures: list[str] = []
        for name, slot, key_tag, attr_tag, fp_tag, date_tag in (
            (
                "SIG",
                self.data.sig,
                DataObject.DO_SIG_KEY,
                DataObject.DO_SIG_ATTR,
                DataObject.DO_FINGERPRINT_WR_SIG,
                DataObject.DO_DATES_WR_SIG,
            ),
            (
                "DEC",
                self.data.dec,
                DataObject.DO_DEC_KEY,
                DataObject.DO_DEC_ATTR,
                DataObject.DO_FINGERPRINT_WR_DEC,
                DataObject.DO_DATES_WR_DEC,
            ),
            (
                "AUT",
                self.data.aut,
                DataObject.DO_AUT_KEY,
                DataObject.DO_AUT_ATTR,
                DataObject.DO_FINGERPRINT_WR_AUT,
                DataObject.DO_DATES_WR_AUT,
            ),
        ):
            if len(slot.fingerprint) != 20 or not any(slot.fingerprint):
                continue
            derivation, sw = self._seed_key_matching(slot, key_tag, derivations)
            if derivation is not None:
                derivations = (derivation, SEED_MODE_LEGACY if derivation == SEED_MODE_V2 else SEED_MODE_V2)
                continue
            if sw == ErrorCodes.ERR_SUCCESS:
                failure = f"{name} does not match the backup (other recovery phrase or modified backup)"
            else:
                failure = f"{name} generation refused ({sw:04x})"
            # Writing the key attributes erases the regenerated key
            sw = self._put_data(attr_tag, slot.attribute)
            if sw != ErrorCodes.ERR_SUCCESS:
                failure += f", and not erased ({sw:04x})"
            failures.append(failure)
            self._put_data(fp_tag, bytes(20))
            self._put_data(date_tag, bytes(4))
        if failures:
            raise GPGCardExcpetion(ErrorCodes.ERR_INTERNAL, f"Keys not restored: {'; '.join(failures)}")

    def _seed_key_matching(self, slot: KeyInfo, key_tag: int, derivations: tuple[int, ...]) -> tuple[int | None, int]:
        """Regenerate a key in SEED mode with each derivation in turn, until it matches its fingerprint

        Args:
            slot (KeyInfo):           Restored key information
            key_tag (int):            Key to regenerate
            derivations (tuple[int]): GEN ASYM KEY P2 values to try

        Returns:
            The derivation of the key matching the backup fingerprint, or None, and the status word
            of the last generation when every generation was refused, or ERR_SUCCESS
        """

        date = int(slot.date.replace(tzinfo=UTC).timestamp())
        refused = ErrorCodes.ERR_SUCCESS
        generated = False
        for p2 in derivations:
            resp, sw = self._generate_key(bytes.fromhex(f"004780{p2:02x}02{key_tag:02x}00"))
            if sw != ErrorCodes.ERR_SUCCESS:
                refused = sw
                continue
            generated = True
            pubkey = self._decode_tlv(self._decode_tlv(resp).get(DataObject.DO_PUB_KEY, b""))
            if key_fingerprint(slot.attribute, pubkey, date) == slot.fingerprint:
                return p2, ErrorCodes.ERR_SUCCESS
        return None, ErrorCodes.ERR_SUCCESS if generated else refused

    ############### Information decoding ###############
    def decode_AID(self) -> dict:
        """Decode Application IDentity information"""

        return {
            "AID": f"{self.data.AID}",
            "RID": f"{self.data.AID[0:10]}",
            "Application": f"{self.data.AID[10:12]}",
            "Version": f"{int(self.data.AID[12:14]):d}.{int(self.data.AID[14:16]):d}",
            "Manufacturer": f"{self.data.AID[16:20]}",
            "Serial": f"{self.data.AID[20:28]}",
        }

    def decode_histo(self) -> dict:
        """Decode Historical Bytes information"""

        return {"historical bytes": self.data.histo_bytes.hex()}

    def decode_extlength(self) -> dict:
        """Decode Extended Length information"""

        d = {
            "Command": "N/A",
            "Response": "N/A",
        }

        if self.data.ext_length:
            d["Command"] = f"{self._get_int(self.data.ext_length, offset=2):d}"
            d["Response"] = f"{self._get_int(self.data.ext_length, offset=6):d}"
        return d

    def decode_ext_capabilities(self) -> dict:
        """Decode Extended Capabilities information"""

        d = {}
        b1 = self.data.ext_capabilities[0]
        if b1 & 0x80:
            if self.data.ext_capabilities[1] == 1:
                d["Secure Messaging"] = "✓: AES 128 bits"
            elif self.data.ext_capabilities[1] == 2:
                d["Secure Messaging"] = "✓: AES 256 bits"
            else:
                d["Secure Messaging"] = "✓: ?? bits"
        else:
            d["Secure Messaging"] = "✗"

        if b1 & 0x40:
            max_val = self._get_int(self.data.ext_capabilities, offset=2)
            d["Get Challenge"] = f"✓ (Max length: {max_val:d})"
        else:
            d["Get Challenge"] = "✗"

        if b1 & 0x20:
            d["Key import"] = "✓"
        else:
            d["Key import"] = "✗"

        if b1 & 0x10:
            d["PW status"] = "Changeable"
        else:
            d["PW status"] = "Fixed"

        if b1 & 0x08:
            d["Private DOs"] = "✓"
        else:
            d["Private DOs"] = "✗"

        if b1 & 0x04:
            d["Algo attributes"] = "Changeable"
        else:
            d["Algo attributes"] = "Fixed"

        if b1 & 0x02:
            d["PSO:DEC AES"] = "✓"
        else:
            d["PSO:DEC AES"] = "✗"

        if b1 & 0x01:
            d["Key Derived Format"] = "✓"
        else:
            d["Key Derived Format"] = "✗"

        max_val = self._get_int(self.data.ext_capabilities, offset=4)
        d["Max Cert len"] = f"{max_val:d}"
        max_val = self._get_int(self.data.ext_capabilities, offset=6)
        d["Max Special DO"] = f"{max_val:d}"

        if self.data.ext_capabilities[8]:
            d["PIN 2 format"] = "✓"
        else:
            d["PIN 2 format"] = "✗"
        if self.data.ext_capabilities[9]:
            d["MSE"] = "✓"
        else:
            d["MSE"] = "✗"
        return d

    def decode_pws(self) -> dict:
        """Decode Password information"""

        if self.data.PW_status[0] == 0:
            validity = "Only 1 PSO:CDS"
        elif self.data.PW_status[0] == 1:
            validity = "Several PSO:CDS"
        else:
            validity = f"unknown ({self.data.PW_status[0]:d})"

        cfg = {
            "PW1": {"format": 1, "counter": 4},
            "Reset Counter": {"format": 2, "counter": 5},
            "PW3": {"format": 3, "counter": 6},
        }

        d = {}
        for name, pw in cfg.items():
            if self.data.PW_status[pw["format"]] & 0x80:
                fmt = "Format-2"
            else:
                fmt = "UTF-8"
            pwlen = self.data.PW_status[pw["format"]] & 0x7F
            counter = self.data.PW_status[pw["counter"]]
            d[name] = f"{fmt} ({pwlen:d} bytes), Error Counter={counter:d}"
            if name == "PW1":
                d[name] += f", Validity={validity}"
        return d

    def decode_hardware(self) -> dict:
        """Decode Hardware features information"""

        d = {}
        d["Display"] = "✓" if self.data.hw_features & 0x80 else "✗"
        d["Biometric sensor"] = "✓" if self.data.hw_features & 0x40 else "✗"
        d["Button/Keypad"] = "✓" if self.data.hw_features & 0x20 else "✗"
        d["LED"] = "✓" if self.data.hw_features & 0x10 else "✗"
        d["Loudspeaker"] = "✓" if self.data.hw_features & 0x08 else "✗"
        d["Microphone"] = "✓" if self.data.hw_features & 0x04 else "✗"
        d["Touchscreen"] = "✓" if self.data.hw_features & 0x02 else "✗"
        d["Battery"] = "✓" if self.data.hw_features & 0x01 else "✗"
        return d

    ############### SLOT interface ###############
    def select_slot(self, slot: int) -> None:
        """Select the key slot

        Args:
            slot (int): slot id to select (0 to 3)
        """

        slot_id = slot.to_bytes(1, "big")
        sw = self._put_data(DataObject.CMD_SLOT_CUR, slot_id)
        if sw != ErrorCodes.ERR_SUCCESS:
            raise GPGCardExcpetion(sw, f"Failed to select slot {slot + 1}")
        self.slot_current = slot_id

    def decode_slot(self) -> dict:
        """Decode Slots information

        Returns:
            Slots configuration dictionary
        """

        d = {}
        d["Number of Slots"] = str(self.slot_config[0])
        d["Default Slot"] = str(self.slot_config[1] + 1)
        d["Selection by APDU"] = "✓" if self.slot_config[2] & 0x01 else "✗"
        d["Selection by screen"] = "✓" if self.slot_config[2] & 0x02 else "✗"
        d["Current"] = str(int.from_bytes(self.slot_current, "big") + 1)
        return d

    ############### USER interface ###############
    def set_serial(self, serial: str) -> None:
        """Set the Card serial number

        Args:
            serial (str): New serial number
        """

        if not self.data.AID:
            raise GPGCardExcpetion(ErrorCodes.ERR_INTERNAL, "Invalid AID!")

        self.data.AID = self.data.AID[0:20] + serial
        self._put_data(DataObject.DO_AID, bytes.fromhex(serial))

    def set_name(self, name: str) -> None:
        """Set the Card User name

        Args:
            name (str): New name
        """

        self.data.name = name
        self._put_data(DataObject.DO_CARD_NAME, name.encode("utf-8"))

    def get_name(self) -> str:
        """Get the Card User name"""

        return self.data.name

    def set_login(self, login: str) -> None:
        """Set the Card User login

        Args:
            login (str): New login
        """

        self.data.login = login
        self._put_data(DataObject.DO_LOGIN, login.encode("utf-8"))

    def get_login(self) -> str:
        """Get the Card User login"""

        return self.data.login

    def set_url(self, url: str) -> None:
        """Set the Card User URL

        Args:
            url (str): New URL
        """

        self.data.url = url
        self._put_data(DataObject.DO_URL, url.encode("utf-8"))

    def get_url(self) -> str:
        """Get the Card User URL"""

        return self.data.url

    def set_lang(self, lang: str) -> None:
        """Set the Card User language

        Args:
            lang (str): New language
        """

        self.data.lang = lang
        self._put_data(DataObject.DO_CARD_LANG, lang.encode("utf-8"))

    def get_lang(self) -> str:
        """Get the Card User language"""

        return self.data.lang

    def set_salutation(self, salutation: str) -> None:
        """Set the Card User salutation

        Args:
            salutation (str): New salutation
        """

        try:
            salutation_str = USER_SALUTATION[salutation].encode("utf-8")
        except KeyError as err:
            raise GPGCardExcpetion(ErrorCodes.ERR_INTERNAL, f"Invalid salutation value ({salutation})!") from err

        self.data.salutation = salutation
        self._put_data(DataObject.DO_CARD_SALUTATION, salutation_str)

    def get_salutation(self) -> str:
        """Get the Card User salutation"""

        return self.data.salutation

    ############### PASSWORD interface ###############
    def verify_pin(self, pw: PassWord, value: str, pinpad: bool = False) -> bool:
        """Verify the password

        Args:
              pw (PassWord): Password type, corresponding to User, Admin
              value (str)  : Password value
              pinpad (bool): Indicate to use pinpad

        Return:
            Success / KO boolean
        """

        value = value if value else ""
        if pinpad:
            apdu = bytes.fromhex(f"EF2000{pw:02x}00")
        else:
            b_value = value.encode("utf-8")
            apdu = bytes.fromhex(f"002000{pw:02x}{len(b_value):02x}") + b_value
        _, sw = self._exchange(apdu)
        return sw == ErrorCodes.ERR_SUCCESS

    def change_pin(self, pw: PassWord, cur_value: str, new_value: str) -> bool:
        """Update the password

        Args:
            pw (PassWord):   Password type, corresponding to User, Admin
            cur_value (str): Current password value
            new_value (str): New password value

        Return:
            Success / KO boolean
        """

        data = cur_value.encode("utf-8") + new_value.encode("utf-8")
        apdu = bytes.fromhex(f"002400{pw:02x}{len(data):02x}") + data
        _, sw = self._exchange(apdu)
        return sw == ErrorCodes.ERR_SUCCESS

    def set_RC(self, value: str) -> bool:
        """Set the User Password Resetting Code

        Args:
            value (str): Resetting Code value

        Return:
            Success / KO boolean
        """

        b_value = value.encode("utf-8")
        return self._put_data(DataObject.DO_RESET_CODE, b_value) == ErrorCodes.ERR_SUCCESS

    def reset_PW1(self, RC: str, value: str) -> bool:
        """Reset the User Password with Resetting Code

        Args:
            RC (str):    Resetting Code value
            value (str): User Password value

        Return:
            Success / KO boolean
        """

        p1 = 2 if len(RC) == 0 else 0
        data = RC.encode("utf-8") + value.encode("utf-8")
        apdu = bytes.fromhex(f"002C{p1:02x}81{len(data):02x}") + data
        _, sw = self._exchange(apdu)
        return sw == ErrorCodes.ERR_SUCCESS

    ############### KEYS interface ###############
    def decode_key_uif(self, key: str) -> str:
        """Decode the selected key User Interaction Flag

        Args:
            key (str): Key type (SIG, DC, AUT)

        Return:
            UIF status for the selected key
        """

        uif = self._get_key_object(key).uif
        if uif == 0:
            return "✗"
        if uif == 1:
            return "✓"
        if uif == 2:
            return "✓ (Permanent)"
        return ""

    def get_key_date(self, key: str) -> str:
        """Get key Creation Date

        Args:
            key (str): Key type (SIG, DC, AUT)

        Return:
            Key Creation Date
        """

        return str(self._get_key_object(key).date)

    def get_sig_count(self) -> int:
        """Get Digital Signatures Count

        Return:
            Number of Digital Signatures Count
        """

        return self.data.digital_counter

    def get_rsa_pub_exp(self) -> int:
        """Get RSA Public Exponent

        Return:
            RSA Public Exponent
        """

        return self.data.rsa_pub_exp

    def get_key_cert(self, key: str) -> str:
        """Get key Certificate

        Args:
            key (str): Key type (SIG, DC, AUT)

        Return:
            Key Certificate, hex encoded
        """

        cert = self._get_key_object(key).cert
        return binascii.hexlify(cert).decode("ascii") if cert else "N/A"

    def set_template(self, key: str, template: str) -> None:
        """Set key Template

        Args:
            key (str):      Key type (SIG, DC, AUT)
            template (str): Key template
        """

        if template not in KEY_TEMPLATES:
            raise GPGCardExcpetion(ErrorCodes.ERR_INTERNAL, f"Invalid template: {template}")

        data = binascii.unhexlify(KEY_TEMPLATES[template])
        if key == KeyTypes.KEY_SIG:
            self._put_data(DataObject.DO_SIG_ATTR, data)
        elif key == KeyTypes.KEY_DEC:
            self._put_data(DataObject.DO_DEC_ATTR, data)
        elif key == KeyTypes.KEY_AUT:
            self._put_data(DataObject.DO_AUT_ATTR, data)

    def set_key_fingerprint(self, key: str, data: bytes) -> None:
        """Set key fingerprint

        Args:
            key (str):    Key type (SIG, DC, AUT)
            data (bytes): Fingerprint
        """

        if key == KeyTypes.KEY_SIG:
            self.data.sig.fingerprint = data
            self._put_data(DataObject.DO_FINGERPRINT_WR_SIG, data)
        elif key == KeyTypes.KEY_AUT:
            self.data.aut.fingerprint = data
            self._put_data(DataObject.DO_FINGERPRINT_WR_AUT, data)
        elif key == KeyTypes.KEY_DEC:
            self.data.dec.fingerprint = data
            self._put_data(DataObject.DO_FINGERPRINT_WR_DEC, data)

    def get_key_fingerprint(self, key: str) -> str:
        """Get key fingerprint

        Args:
            key (str): Key type (SIG, DC, AUT)

        Return:
            Key Fingerprint
        """

        fingerprint = self._get_key_object(key).fingerprint
        sdata = binascii.hexlify(fingerprint).decode("ascii")
        return sdata if sdata != "0" * 40 else "N/A"

    def get_key_CA_fingerprint(self, key: str) -> str:
        """Get key CA fingerprint

        Args:
              ey (str): Key type (SIG, DC, AUT)

        Return:
            Key CA Fingerprint
        """

        fingerprint = self._get_key_object(key).ca_fingerprint
        sdata = binascii.hexlify(fingerprint).decode("ascii")
        return sdata if sdata != "0" * 40 else "N/A"

    def decode_attributes(self, key: str) -> str:
        """Decode key attribute

        Args:
            key (str): Key type (SIG, DC, AUT)

        Return:
            String with attributes and size
        """

        attributes = self._get_key_object(key).attribute
        if not attributes or len(attributes) == 0:
            return ""

        if attributes[0] == PubkeyAlgo.RSA:
            if attributes[5] == 0:
                fmt = "standard (e, p, q)"
            elif attributes[5] == 1:
                fmt = "standard with modulus (n)"
            elif attributes[5] == 2:
                fmt = "crt (Chinese Remainder Theorem)"
            elif attributes[5] == 3:
                fmt = "crt (Chinese Remainder Theorem) with modulus (n)"
            ret = f"RSA-{self._get_int(attributes, offset=1)}"
            ret += f", Format: {fmt}"
            ret += f", Exponent size: {self._get_int(attributes, offset=3)}"
            return ret

        if attributes[0] == PubkeyAlgo.ECDSA:
            return "ECDSA"
        if attributes[0] == PubkeyAlgo.ECDH:
            return "ECDH"
        if attributes[0] == PubkeyAlgo.EDDSA:
            return "EDDSA"
        return ""

    def asymmetric_key(self, key: str, action: str, derivation: int = 0) -> dict:
        """Asymmetric key operation

        Args:
            key (str):    Key type (SIG, DC, AUT)
            action (str): Generate or Read
            derivation (int): GEN ASYM KEY P2, 0 for the default generation

        Return:
            Public key information:
                RSA (Encrypt or Sign): {
                    "id":     (int) 1,
                    "Modulus":  (int)
                    "Pub Exp"   (int)
                }
                ECDSA for PSO:CDS and INT-AUT: {
                    "id":     (int) 19,
                    "OID":    (bytes)
                }
                ECDH for PSO:DEC {
                    "id":     (int) 18,
                    "OID":    (bytes)
                }
        """

        if action not in KEY_OPERATIONS:
            raise GPGCardExcpetion(ErrorCodes.ERR_INTERNAL, f"Invalid Key operation: {action}")

        op = KEY_OPERATIONS[action]
        attributes = None
        b_key: int = 0
        if key == KeyTypes.KEY_SIG:
            attributes = self.data.sig.attribute
            b_key = DataObject.DO_SIG_KEY
        elif key == KeyTypes.KEY_DEC:
            attributes = self.data.dec.attribute
            b_key = DataObject.DO_DEC_KEY
        elif key == KeyTypes.KEY_AUT:
            attributes = self.data.aut.attribute
            b_key = DataObject.DO_AUT_KEY
        if not attributes or len(attributes) == 0:
            raise GPGCardExcpetion(ErrorCodes.ERR_INTERNAL, "Invalid key attribute!")

        if attributes[0] not in set(iter(PubkeyAlgo)):
            raise GPGCardExcpetion(ErrorCodes.ERR_INTERNAL, "Invalid key ID in attribute!")

        d = {}
        tags = self._asym_key_pair(op, b_key, derivation)

        if attributes[0] == PubkeyAlgo.RSA:
            d["ID"] = f"RSA-{self._get_int(attributes, offset=1)}"
            d["Modulus"] = tags[0x81].hex()
            d["Pub Exp"] = f"0x{tags[0x82].hex()}"
        else:
            if attributes[0] == PubkeyAlgo.ECDSA:
                d["ID"] = "ECDSA"
            if attributes[0] == PubkeyAlgo.ECDH:
                d["ID"] = "ECDH"
            if attributes[0] == PubkeyAlgo.EDDSA:
                d["ID"] = "EDDSA"
            d["oid"] = tags[0x86].hex()

        if attributes[0] == PubkeyAlgo.RSA:
            if action == "Generate":
                # Set the generation date
                self._set_key_date_now(key)

            # Get the generation date
            date = self.get_key_date(key)
            dt = datetime.strptime(date, "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)
            kdate = int(dt.timestamp())
            d["Creation date"] = date

            # Compute the fingerprint https://www.rfc-editor.org/rfc/rfc4880#section-12.2
            modulus: bytes = bytes.fromhex(d["Modulus"])
            ksize: int = self._get_int(attributes, offset=1)
            exponent: int = int.from_bytes(tags[0x82], "big")
            exp_bytes: bytes = exponent.to_bytes((exponent.bit_length() + 7) // 8, "big")
            # version, date, algorithm, then the modulus and exponent MPIs
            size: int = 1 + 4 + 1 + 2 + int(ksize / 8) + 2 + len(exp_bytes)

            header: bytes = bytes.fromhex(f"99{size:04x}04{kdate:08x}01{ksize:04x}")
            footer: bytes = exponent.bit_length().to_bytes(2, "big") + exp_bytes
            data: bytes = header + modulus + footer

            _hash = sha1()
            _hash.update(data)
            result: bytes = _hash.digest()
            d["Fingerprint"] = result.hex()
            if action == "Generate":
                self.set_key_fingerprint(key, result)

        return d

    # ===============================================================
    # Internal functions
    # ===============================================================

    def _get_key_object(self, key: str) -> KeyInfo:
        """Get KeyInfo data class object

        Args:
            key (str): Key type (SIG, DC, AUT)

        Return:
            KeyInfo Object
        """

        if key == KeyTypes.KEY_SIG:
            return self.data.sig
        if key == KeyTypes.KEY_AUT:
            return self.data.aut
        if key == KeyTypes.KEY_DEC:
            return self.data.dec

        raise GPGCardExcpetion(ErrorCodes.ERR_INTERNAL, f"Invalid key type {key}!")

    def _get_data(self, tag: int, bnext: bool = False) -> bytes:
        """Send APDU command to GET a specific Data Object

        Args:
            tag (int): Data Object tag

        Return:
            Data Object bytes
        """

        ins = 0xCC if bnext else 0xCA
        apdu = bytes.fromhex(f"00{ins:02x}{tag:04x}00")
        resp, _ = self._exchange(apdu)
        return resp

    def _read_data(self, tag: int, bnext: bool = False, missing: tuple[int, ...] = ()) -> bytes:
        """GET a Data Object, failing on any status other than success

        Args:
            tag (int):       Data Object tag
            bnext (bool):    Read the next occurrence
            missing (tuple): Status words meaning that the Data Object is absent

        Return:
            Data Object bytes, empty when absent
        """

        ins = 0xCC if bnext else 0xCA
        apdu = bytes.fromhex(f"00{ins:02x}{tag:04x}00")
        resp, sw = self._exchange(apdu)
        if sw in missing:
            return b""
        if sw != ErrorCodes.ERR_SUCCESS:
            raise GPGCardExcpetion(sw, f"Failed to read Data Object {tag:04x}")
        return resp

    def _select_cert(self, occurrence: int) -> bool:
        """SELECT DATA of a cardholder certificate occurrence

        Args:
            occurrence (int): 0 for AUT, 1 for DEC, 2 for SIG

        Return:
            False when the card does not support SELECT DATA
        """

        apdu = bytes.fromhex(f"00A5{occurrence:02x}04")
        _, sw = self._exchange(apdu, bytes.fromhex(f"60045C02{DataObject.DO_CERT:04x}"))
        if sw == ErrorCodes.ERR_INS_NOT_SUPPORTED:
            return False
        if sw != ErrorCodes.ERR_SUCCESS:
            raise GPGCardExcpetion(sw, f"Failed to select certificate occurrence {occurrence}")
        return True

    def _put_data(self, tag: int, data: bytes) -> int:
        """Send APDU command to PUT a Data Object value

        Args:
            tag (int):    Data Object tag
            data (bytes): Data Object bytes

        Return:
            Status Word
        """

        apdu = bytes.fromhex(f"00DA{tag:04x}")
        _, sw = self._exchange(apdu, data)
        return sw

    def _asym_key_pair(self, op: int, key: int, derivation: int = 0) -> dict:
        """Asymmetric key pair operation

        Args:
            op (int):  Operation to execute
            key (int): Key type
            derivation (int): GEN ASYM KEY P2, 0 for the default generation

        Return:
            Public key decoded data bytes
        """

        apdu = bytes.fromhex(f"0047{op:02x}{derivation:02x}02{key:02x}00")
        resp, sw = self._generate_key(apdu) if op == KEY_OPERATIONS["Generate"] else self._exchange(apdu)
        if sw != ErrorCodes.ERR_SUCCESS:
            raise GPGCardExcpetion(ErrorCodes.ERR_INTERNAL, "Key operation error!")
        tags = self._decode_tlv(resp)
        return self._decode_tlv(tags[DataObject.DO_PUB_KEY])

    def _conv_date_from_bytes(self, key: str, data: bytes) -> None:
        """Convert date from bytes to datetime local dataclass

        Args:
            key (str):    Key type (SIG, DC, AUT)
            data (bytes): Date value
        """

        idate = int.from_bytes(data, "big")
        self._get_key_object(key).date = datetime.utcfromtimestamp(idate)

    def _set_key_date_now(self, key: str) -> None:
        """Set Key creation date

        Args:
            key (str):    Key type (SIG, DC, AUT)
        """

        dt = datetime.utcnow().replace(microsecond=0)
        bdate = int(dt.replace(tzinfo=UTC).timestamp()).to_bytes(4, "big")
        tag: DataObject | None = None
        if key == KeyTypes.KEY_SIG:
            self.data.sig.date = dt
            tag = DataObject.DO_DATES_WR_SIG
        elif key == KeyTypes.KEY_AUT:
            self.data.aut.date = dt
            tag = DataObject.DO_DATES_WR_AUT
        elif key == KeyTypes.KEY_DEC:
            self.data.dec.date = dt
            tag = DataObject.DO_DATES_WR_DEC
        if tag:
            self._put_data(tag, bdate)

    def _decode_tlv(self, tlv: bytes) -> dict:
        """Decode TLV fields

        Args:
            tlv (bytes): Input data bytes to parse

        Returns:
            dict {t: v, t:v, ...}
        """

        tags = {}
        offset = 0
        while offset < len(tlv):
            # one or two byte tag, then a one byte length or 81/82 followed by the length
            tag_len = 2 if (tlv[offset] & 0x1F) == 0x1F else 1
            if offset + tag_len + 1 > len(tlv):
                raise GPGCardExcpetion(ErrorCodes.ERR_INTERNAL, "Truncated TLV data")
            tag = int.from_bytes(tlv[offset : offset + tag_len], "big")
            offset += tag_len
            length = tlv[offset]
            offset += 1
            if length & 0x80:
                size = length & 0x7F
                if size not in (1, 2) or offset + size > len(tlv):
                    raise GPGCardExcpetion(ErrorCodes.ERR_INTERNAL, f"Invalid TLV length for tag {tag:x}")
                length = int.from_bytes(tlv[offset : offset + size], "big")
                offset += size
            if offset + length > len(tlv):
                raise GPGCardExcpetion(ErrorCodes.ERR_INTERNAL, f"Truncated TLV value for tag {tag:x}")
            if tag in tags:
                raise GPGCardExcpetion(ErrorCodes.ERR_INTERNAL, f"Duplicate TLV tag {tag:x}")
            tags[tag] = tlv[offset : offset + length]
            offset += length
        return tags

    def _transmit(self, data: bytes, long_resp: bool = False) -> tuple[bytes, int, int]:
        """Transmit data, and get the response

        Args:
            data (bytes): APDU to transmit
            long_resp (bool): Indicate if long response is expected

        Return:
            Response data bytes and the Status Word
        """

        self.add_log("send", data)
        sw, resp = self.transport.exchange_raw(data)
        sw1 = (sw >> 8) & 0xFF
        sw2 = sw & 0xFF
        self.add_log("recv", resp, sw)
        if sw != ErrorCodes.ERR_SUCCESS and not long_resp:
            raise GPGCardExcpetion(sw, "")
        return resp, sw1, sw2

    def _generate_key(self, apdu: bytes) -> tuple[bytes, int]:
        """Send a GEN ASYM KEY command, then let the device settle before the next command

        Args:
            apdu (bytes): GEN ASYM KEY command

        Returns:
            Response data and status word
        """

        resp, sw = self._exchange(apdu)
        time.sleep(KEY_GENERATION_SETTLE_S)
        return resp, sw

    def _exchange(self, apdu: bytes, data: bytes = b"") -> tuple[bytes, int]:
        """Exchange APDU, and get the response

        Args:
            apdu (bytes): APDU content
            data (bytes): Data to transmit

        Return:
            Response data bytes and the Status Word
        """

        # send
        apdux: bytes = b""
        resp: bytes = b""
        if len(data) > 0:
            if len(data) > APDU_MAX_SIZE:
                cla: bytes = (apdu[0] | APDU_CHAINING_MODE).to_bytes(1, "big")
                m_apdu: bytes = cla + apdu[1:5] + APDU_MAX_SIZE.to_bytes(1, "big")
            while len(data) > APDU_MAX_SIZE:
                apdux = m_apdu + data[0:APDU_MAX_SIZE]
                self._transmit(apdux)
                data = data[APDU_MAX_SIZE:]
            apdu += len(data).to_bytes(1, "big") + data

        resp, sw1, sw2 = self._transmit(apdu, True)

        # receive
        response = bytearray(resp)
        chunks = 0
        while sw1 == ErrorCodes.ERR_SW1_VALID:
            chunks += 1
            if chunks > RESPONSE_MAX_CHUNKS or len(response) > RESPONSE_MAX_SIZE:
                raise GPGCardExcpetion((sw1 << 8) | sw2, "Response too long")
            apdux = bytes.fromhex(f"00c00000{sw2:02x}")
            resp2, sw1, sw2 = self._transmit(apdux, True)
            response += resp2
        sw = (sw1 << 8) | sw2
        return bytes(response), sw

    def _get_int(self, buffer: bytes, size: int = 2, offset: int = 0) -> int:
        """Exchange APDU, and get the response

        Args:
            buffer (bytes): data content
            offset (int): Offset of MSB

        Return:
            Converted int
        """

        if size == 2:
            return (buffer[offset] << 8) | buffer[offset + 1]
        if size == 3:
            return (buffer[offset] << 16) | (buffer[offset + 1] << 8) | buffer[offset + 2]
        if size == 4:
            return (buffer[offset] << 24) | (buffer[offset + 1] << 16) | (buffer[offset + 2] << 8) | buffer[offset + 3]
        return 0
