# SPDX-License-Identifier: GPL-3.0-or-later
"""A made-up certificate hierarchy shaped like Yubico's, and a fake FIDO2 key that
signs attestations with it. Nothing here is a real Yubico certificate."""

import datetime
import hashlib
import os
from dataclasses import dataclass, field

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

AAGUID = bytes.fromhex("a25342c03cdc44148e46f4807fca511c")
_NOW = datetime.datetime.now(datetime.UTC)


def _name(cn, ou=None):
    attrs = [x509.NameAttribute(NameOID.COUNTRY_NAME, "SE"),
             x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Yubico AB")]
    if ou:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, ou))
    attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, cn))
    return x509.Name(attrs)


def make_cert(cn, key, issuer=None, issuer_key=None, ca=True, ou=None, aaguid=None,
              days=(-30, 3650)):
    subject = _name(cn, ou)
    b = (x509.CertificateBuilder()
         .subject_name(subject)
         .issuer_name(issuer.subject if issuer else subject)
         .public_key(key.public_key())
         .serial_number(x509.random_serial_number())
         .not_valid_before(_NOW + datetime.timedelta(days=days[0]))
         .not_valid_after(_NOW + datetime.timedelta(days=days[1]))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if aaguid:
        b = b.add_extension(x509.UnrecognizedExtension(
            x509.ObjectIdentifier("1.3.6.1.4.1.45724.1.1.4"), b"\x04\x10" + aaguid), False)
    return b.sign(issuer_key or key, hashes.SHA256())


def new_key():
    return ec.generate_private_key(ec.SECP256R1())


def pem(*certs):
    return "".join(c.public_bytes(serialization.Encoding.PEM).decode() for c in certs)


@dataclass
class TestPki:
    root: x509.Certificate
    root_key: object
    inter: x509.Certificate
    inter_key: object
    fido_ca: x509.Certificate
    fido_ca_key: object
    piv_ca: x509.Certificate
    piv_ca_key: object
    folder: str = ""


def make_pki(folder=None):
    rk = new_key()
    root = make_cert("Test Attestation Root 1", rk)
    ik = new_key()
    inter = make_cert("Test Attestation Intermediate B 1", ik, root, rk)
    fk = new_key()
    fido_ca = make_cert("Test FIDO Attestation B 1", fk, inter, ik)
    pk = new_key()
    piv_ca = make_cert("Test PIV Attestation B 1", pk, inter, ik)
    pki = TestPki(root, rk, inter, ik, fido_ca, fk, piv_ca, pk)
    if folder:
        write_signed_pki(pki, folder, default_signer())
    return pki


# ---- a fake FIDO2 key -------------------------------------------------------------------


@dataclass
class FakeInfo:
    options: dict = field(default_factory=dict)
    firmware_version: int = 0


class FakeDevice:
    closed = False

    def close(self):
        self.closed = True


class FakeCtap:
    """Ctap2 stand-in: signs a packed attestation with a leaf from `pki`."""

    def __init__(self, pki, options=None, signer=None, error=None, want_pin=None):
        self.pki = pki
        self.info = FakeInfo(options or {})
        self.leaf_key = new_key()
        issuer, issuer_key = (pki.fido_ca, pki.fido_ca_key) if signer is None else signer
        self.leaf = make_cert("Test Yubico FIDO EE Serial 1", self.leaf_key, issuer,
                              issuer_key, ca=False, ou="Authenticator Attestation",
                              aaguid=AAGUID)
        self.error = error
        self.want_pin = want_pin
        self.calls = []

    def __call__(self, dev):  # used as ctap_for
        return self

    def make_credential(self, cdh, rp, user, key_params, options=None, pin_uv_param=None,
                        pin_uv_protocol=None, **kw):
        assert "event" in kw  # keydash passes a cancel event
        # The call must also fit the real fido2 Ctap2.make_credential.
        import inspect

        from fido2.ctap2 import Ctap2

        inspect.signature(Ctap2.make_credential).bind(
            None, cdh, rp, user, key_params, options=options, pin_uv_param=pin_uv_param,
            pin_uv_protocol=pin_uv_protocol, **kw)
        from fido2.cose import ES256
        from fido2.ctap import CtapError
        from fido2.ctap2 import AttestationResponse
        from fido2.webauthn import AttestedCredentialData, AuthenticatorData

        self.calls.append({"options": options, "pin": pin_uv_param, "rp": rp})
        if self.error is not None:
            raise CtapError(self.error)
        if self.want_pin and pin_uv_param is None:
            raise CtapError(CtapError.ERR.PUAT_REQUIRED)
        cred_key = new_key()
        cred = AttestedCredentialData.create(
            AAGUID, os.urandom(16), ES256.from_cryptography_key(cred_key.public_key()))
        auth = AuthenticatorData.create(hashlib.sha256(rp["id"].encode()).digest(),
                                        0x41, 1, cred)
        sig = self.leaf_key.sign(bytes(auth) + cdh, ec.ECDSA(hashes.SHA256()))
        der = self.leaf.public_bytes(serialization.Encoding.DER)
        return AttestationResponse(fmt="packed", auth_data=auth,
                                   att_stmt={"alg": -7, "sig": sig, "x5c": [der]})


class FakeClientPin:
    """fido2 ClientPin stand-in: records what token keydash asked for."""

    calls: list = []

    class protocol:  # noqa: N801 - mirrors ClientPin.protocol
        VERSION = 2

        @staticmethod
        def authenticate(token, message):
            return b"auth:" + token + message[:4]

    def __init__(self, ctap):
        self.ctap = ctap

    def get_pin_token(self, pin, permissions=None, permissions_rpid=None):
        FakeClientPin.calls.append((pin, permissions, permissions_rpid))
        return b"token"


def piv_files(pki, folder, imported=()):
    """Slot F9's certificate and attestations of 9A and 9C, as ykman would write them,
    with each slot's private key (SLOT.key) for signing certificate requests."""
    f9_key = new_key()
    f9 = make_cert("Test Yubico PIV Attestation", f9_key, pki.piv_ca, pki.piv_ca_key)
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, "f9.pem"), "w") as f:
        f.write(pem(f9))
    for slot in ("9a", "9c"):
        if slot in imported:
            continue
        slot_key = new_key()
        leaf = make_cert(f"YubiKey PIV Attestation {slot.upper()}", slot_key, f9, f9_key,
                         ca=False)
        with open(os.path.join(folder, f"{slot}.pem"), "w") as f:
            f.write(pem(leaf))
        with open(os.path.join(folder, f"{slot}.key"), "wb") as f:
            f.write(slot_key.private_bytes(serialization.Encoding.PEM,
                                           serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))


# ---- a test OpenPGP signer, standing in for Yubico's key -------------------------------


@dataclass
class TestSigner:
    home: str
    fpr: str
    public: bytes  # armored public key

    def sign(self, data: bytes) -> bytes:
        return _gpg(self.home, "--detach-sign", "--local-user", self.fpr, input=data)


def _gpg(home, *args, input=b"", faked=None):
    import subprocess

    extra = ["--faked-system-time", faked] if faked else []
    p = subprocess.run(["gpg", "--homedir", home, "--batch", "--pinentry-mode", "loopback",
                        "--passphrase", "", *extra, *args], input=input,
                       capture_output=True, timeout=120, check=True)
    return p.stdout


_SIGNER = []


def default_signer():
    """One test signer for the whole run (conftest.py trusts its fingerprint)."""
    if not _SIGNER:
        import atexit
        import subprocess
        import tempfile

        home = tempfile.mkdtemp(prefix="keydash-test-gpg-")
        _SIGNER.append(make_signer(home))
        atexit.register(subprocess.run, ["gpgconf", "--homedir", home, "--kill", "all"],
                        capture_output=True)
    return _SIGNER[0]


def make_signer(home, expired=False):
    """A new ed25519 signing key in its own GnuPG home. With expired=True the key was
    made (and signs) in 2020 and expired in 2021."""
    os.makedirs(home, mode=0o700, exist_ok=True)
    faked = "20200101T000000" if expired else None
    _gpg(home, "--quick-gen-key", "keydash test signer <test@keydash.invalid>", "ed25519",
         "sign", "2021-01-01" if expired else "never", faked=faked)
    colons = _gpg(home, "--with-colons", "--list-keys").decode()
    fpr = next(ln.split(":")[9] for ln in colons.splitlines() if ln.startswith("fpr:"))
    signer = TestSigner(home, fpr, _gpg(home, "--armor", "--export", fpr))
    if expired:
        signer.sign = lambda data: _gpg(home, "--detach-sign", "--local-user", fpr,
                                        input=data, faked="20200601T000000")
    return signer


def write_signed_pki(pki, folder, signer, roots=None):
    """make_pki's files, with the roots file signed by `signer` and its key saved."""
    folder = str(folder)
    os.makedirs(folder, exist_ok=True)
    data = ("Test roots\n" + pem(*(roots or [pki.root]))).encode()
    with open(os.path.join(folder, "yubico-ca-certs.txt"), "wb") as f:
        f.write(data)
    with open(os.path.join(folder, "yubico-ca-certs.txt.sig"), "wb") as f:
        f.write(signer.sign(data))
    with open(os.path.join(folder, "yubico-intermediate.pem"), "w") as f:
        f.write(pem(pki.inter, pki.fido_ca, pki.piv_ca))
    with open(os.path.join(folder, "yubico-signing-key.asc"), "wb") as f:
        f.write(signer.public)
    pki.folder = folder
    return data


def revoke(signer):
    """The signer's public key with its revocation (gpg makes one with every key)."""
    with open(os.path.join(signer.home, "openpgp-revocs.d", f"{signer.fpr}.rev")) as f:
        cert = f.read().replace(":-----BEGIN", "-----BEGIN")
    _gpg(signer.home, "--import", input=cert.encode())
    return _gpg(signer.home, "--armor", "--export", signer.fpr)


def late_signature(home, data):
    """(fingerprint, public key, signature) where the signature was made after the key
    expired: made in June 2020 by a key that expired in March 2020."""
    os.makedirs(home, mode=0o700, exist_ok=True)
    _gpg(home, "--quick-gen-key", "keydash late signer <late@keydash.invalid>", "ed25519",
         "sign", "never", faked="20200101T000000")
    colons = _gpg(home, "--with-colons", "--list-keys").decode()
    fpr = next(ln.split(":")[9] for ln in colons.splitlines() if ln.startswith("fpr:"))
    sig = _gpg(home, "--detach-sign", "--local-user", fpr, input=data, faked="20200601T000000")
    _gpg(home, "--quick-set-expire", fpr, "2020-03-01", faked="20200201T000000")
    return fpr, _gpg(home, "--armor", "--export", fpr), sig
