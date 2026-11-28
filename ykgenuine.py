# SPDX-License-Identifier: GPL-3.0-or-later
"""Is this a genuine YubiKey? Checks the key's attestation against Yubico's roots.

Every YubiKey holds attestation keys and certificates that Yubico puts there at the
factory. Asked to make a new key pair, it signs a statement about it with one of
those keys; only a key holding Yubico's private key can produce a signature that
chains to Yubico's published root certificates.

- FIDO2 (first choice, the check Yubico's own verify page makes): the key makes a
  throwaway credential (nothing is stored on the key; it needs a touch) and signs it
  with its attestation key. This talks to the key's FIDO interface directly through
  Yubico's fido2 library, since ykman has no command for it.
- PIV (fallback): `ykman piv keys attest` signs a statement about a key that was
  generated on the key, with the key's PIV attestation key (slot F9), whose
  certificate `ykman piv certificates export f9` reads. That statement takes no
  challenge, so with the PIV PIN the attested key also signs a certificate request
  naming a random challenge (`ykman piv certificates request`, which only writes a
  file), checked against the attested public key.

Yubico's roots and intermediates (developers.yubico.com/PKI) ship in pki/ next to
this file; `keydash -u` downloads newer copies to $XDG_DATA_HOME/keydash/pki/. A copy
of the roots is used only if Yubico's OpenPGP signature of it checks out (gpgv, with
Yubico's key pinned by fingerprint), every time it is read.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import os
import re
import secrets
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import ExtensionOID

HERE = os.path.dirname(os.path.abspath(__file__))
PKI_BASE_URL = "https://developers.yubico.com/PKI/"
ROOTS_FILE = "yubico-ca-certs.txt"
INTERMEDIATES_FILE = "yubico-intermediate.pem"
SIG_FILE = ROOTS_FILE + ".sig"  # Yubico's OpenPGP signature of the roots
KEY_FILE = "yubico-signing-key.asc"
# The key Yubico signs yubico-ca-certs.txt with, as listed on
# https://developers.yubico.com/Software_Projects/Software_Signing.html
YUBICO_SIGNER = "57A9DEED4C6D962A923BB691816F3ED99921835E"
TRUSTED_SIGNERS = frozenset({YUBICO_SIGNER})
KEY_URL = "https://keys.openpgp.org/vks/v1/by-fingerprint/" + YUBICO_SIGNER
YUBICO_VID = 0x1050
RP_ID = "keydash.invalid"  # a throwaway relying party: nothing is saved for it
_PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)


# PIV attestation takes no challenge, so a device could replay certificates copied from
# a genuine key. With the PIV PIN, keydash also has the attested key sign a certificate
# request naming a random challenge (nothing is written to the key).
PIV_CAVEAT = ("No PIN was given, so the key did not sign a fresh challenge. PIV "
              "attestation alone shows the certificates are Yubico's but cannot rule out "
              "certificates copied from another key.")


class NeedPin(Exception):
    """The key wants its FIDO2 PIN before it makes a credential."""


class CannotCheck(Exception):
    """This method cannot run on this key (the reason is the message)."""


class NeedPivPin(Exception):
    """The PIV attestation checks out; the PIV PIN is needed to prove the key holds the
    attested private key. `verdict` is the result without that proof."""

    def __init__(self, verdict: Verdict):
        super().__init__("the PIV PIN is needed")
        self.verdict = verdict


@dataclass
class Pki:
    roots: list[x509.Certificate] = field(default_factory=list)
    intermediates: list[x509.Certificate] = field(default_factory=list)
    origin: str = ""  # "local" (from -u) or "bundled"
    folder: str = ""
    error: str = ""
    signed: str = ""  # who signed the roots, and when
    local_problem: str = ""  # why a copy -u saved was left out


@dataclass
class Verdict:
    genuine: bool
    method: str  # "FIDO2" or "PIV slot 9A"
    chain: list[str] = field(default_factory=list)  # subject names, leaf first
    detail: str = ""  # why not, or extra facts (the AAGUID)
    fresh: bool = False  # the key signed a fresh challenge, not only shown certificates


# ---- Yubico's certificates ---------------------------------------------------------------


def parse_pem_certs(text: str) -> list[x509.Certificate]:
    out = []
    for block in _PEM_RE.findall(text):
        out.append(x509.load_pem_x509_certificate(block.encode("ascii")))
    return out


def local_pki_dir() -> str:
    base = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    return os.path.join(base, "keydash", "pki")


def bundled_pki_dir() -> str:
    return os.path.join(HERE, "pki")


def check_pki(roots_text: str, inter_text: str) -> tuple[Pki, str]:
    """Parse and sanity-check a pair of files: (Pki, problem or '')."""
    try:
        roots = parse_pem_certs(roots_text)
        inters = parse_pem_certs(inter_text)
    except ValueError as e:
        return Pki(), f"a certificate does not parse: {e}"
    if not roots:
        return Pki(), "no root certificates"
    for r in roots:
        try:
            r.verify_directly_issued_by(r)
        except Exception:  # noqa: BLE001 - any failure means it is not a self-signed root
            return Pki(), f"{name_of(r)} is not a self-signed root"
    # Every intermediate needs a path up to a root: two that only vouch for each
    # other are refused.
    reached, waiting = list(roots), list(inters)
    while waiting:
        ready = [c for c in waiting if any(_issued_by(c, p) for p in reached)]
        if not ready:
            return Pki(), f"intermediate {name_of(waiting[0])} does not chain to a root in the file"
        reached += ready
        waiting = [c for c in waiting if c not in ready]
    return Pki(roots, inters), ""


# ---- Yubico's OpenPGP signature of the roots ----------------------------------------------


class BadSignature(Exception):
    """The roots file is not signed by Yubico's key. `kind` says why: "bad" (the file
    does not match the signature), "revoked", "unsigned" (no usable signature or key),
    or "nogpgv"."""

    def __init__(self, kind: str, message: str):
        super().__init__(message)
        self.kind = kind


def spaced(fpr: str) -> str:
    """A fingerprint the way gpg prints it: 57A9 DEED ... 835E."""
    return " ".join(fpr[i:i + 4] for i in range(0, len(fpr), 4))


def _dearmor(data: bytes) -> bytes:
    """An OpenPGP key as gpgv reads it: binary, unwrapped from ASCII armor if needed."""
    text = data.decode("ascii", "replace")
    m = re.search(r"-----BEGIN PGP PUBLIC KEY BLOCK-----\r?\n(.*?)"
                  r"-----END PGP PUBLIC KEY BLOCK-----", text, re.S)
    if not m:
        return data
    lines = m.group(1).splitlines()
    if "" in lines:  # the armor headers end at the first blank line
        lines = lines[lines.index("") + 1:]
    body = "".join(ln.strip() for ln in lines if not ln.startswith("="))
    try:
        return base64.b64decode(body, validate=True)
    except ValueError:
        return b""


def _gpgv(key: bytes, data: bytes, sig: bytes) -> list[list[str]]:
    """Run gpgv on one signature with one key; its status lines, split into words."""
    gpgv = shutil.which("gpgv")
    if not gpgv:
        raise BadSignature("nogpgv", "gpgv (GnuPG) is not installed, so Yubico's "
                                     "signature of its certificates cannot be checked")
    with tempfile.TemporaryDirectory(prefix="keydash-gpgv-") as tmp:
        paths = {}
        for name, body in (("key.gpg", _dearmor(key)), ("roots", data), ("roots.sig", sig)):
            paths[name] = os.path.join(tmp, name)
            with open(paths[name], "wb") as f:
                f.write(body)
        # GNUPGHOME points at the empty folder, so no keyring of the user's is read.
        env = dict(os.environ, GNUPGHOME=tmp, LC_ALL="C")
        try:
            res = subprocess.run([gpgv, "--status-fd", "1", "--keyring", paths["key.gpg"],
                                  paths["roots.sig"], paths["roots"]],
                                 capture_output=True, text=True, env=env, timeout=60,
                                 stdin=subprocess.DEVNULL)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise BadSignature("unsigned", f"gpgv did not run: {e}") from e
    return [ln.split()[1:] for ln in res.stdout.splitlines()
            if ln.startswith("[GNUPG:] ")]


def verify_roots(data: bytes, sig: bytes, keys: Iterable[bytes] | None = None) -> str:
    """Check Yubico's OpenPGP signature of the roots file. Returns a line saying who
    signed it and when; raises BadSignature.

    Only a signature whose primary key fingerprint is in TRUSTED_SIGNERS counts. The
    fingerprint is worked out from the key itself, so a key file cannot claim it.
    Every copy of the key is checked, and a revocation in any one of them wins, so an
    old copy saved before a revocation cannot outvote a newer one.
    """
    keys = list(key_files_content() if keys is None else keys)
    if not sig:
        raise BadSignature("unsigned", f"{SIG_FILE} is missing")
    good, bad, revoked, expired_late = "", False, False, ""
    for key in keys:
        status = _gpgv(key, data, sig)
        considered = {s[1].upper() for s in status if s[0] == "KEY_CONSIDERED" and len(s) > 1}
        if not considered & TRUSTED_SIGNERS:
            continue  # another key; what gpgv says about it does not matter
        words = {s[0] for s in status if s}
        revoked |= "REVKEYSIG" in words
        bad |= "BADSIG" in words
        if not words & {"GOODSIG", "EXPKEYSIG"}:
            continue
        for s in status:
            # VALIDSIG <signing key> <date> <timestamp> ... <primary key fingerprint>
            if s[0] == "VALIDSIG" and len(s) >= 11 and s[-1].upper() in TRUSTED_SIGNERS:
                if "EXPKEYSIG" in words:
                    made = int(s[3]) if s[3].isdigit() else -1
                    why = (_expired_too_soon(key, s[1].upper(), made) if made >= 0
                           else "gpgv gave no signature time to compare")
                    if why:
                        expired_late = why
                        continue
                good = good or f"signed {s[2]} by Yubico's key {spaced(s[-1].upper())}"
    if revoked:
        raise BadSignature("revoked", "the key that signed Yubico's certificates has been "
                                      "revoked")
    if bad:
        raise BadSignature("bad", f"{ROOTS_FILE} does not match Yubico's signature")
    if good:
        return good
    if expired_late:
        raise BadSignature("unsigned", expired_late)
    raise BadSignature("unsigned", f"{ROOTS_FILE} is not signed by Yubico's key "
                                   f"{spaced(YUBICO_SIGNER)}")


def _expired_too_soon(key: bytes, signing_fpr: str, made: int) -> str:
    """For a signature by a key that has expired since: '' if the signature was made
    while the key was still valid, else why not. gpgv does not say when the key
    expired, so `gpg --show-keys` reads it from the key."""
    gpg = shutil.which("gpg")
    if not gpg:
        return ("Yubico's signing key has expired, and gpg (GnuPG) is needed to check "
                "that the signature was made before then")
    with tempfile.TemporaryDirectory(prefix="keydash-gpg-") as tmp:
        path = os.path.join(tmp, "key.gpg")
        with open(path, "wb") as f:
            f.write(_dearmor(key))
        try:
            res = subprocess.run([gpg, "--homedir", tmp, "--batch", "--with-colons",
                                  "--show-keys", path], capture_output=True, text=True,
                                 env=dict(os.environ, GNUPGHOME=tmp, LC_ALL="C"),
                                 timeout=60, stdin=subprocess.DEVNULL)
        except (OSError, subprocess.TimeoutExpired) as e:
            return f"gpg did not run: {e}"
    expires = None
    rows = [ln.split(":") for ln in res.stdout.splitlines()]
    for prev, row in zip(rows, rows[1:], strict=False):
        if row[0] == "fpr" and len(row) > 9 and row[9].upper() == signing_fpr \
                and prev[0] in ("pub", "sub") and len(prev) > 6:
            expires = int(prev[6]) if prev[6].isdigit() else 0
    if expires is None:
        return "gpg could not read when Yubico's signing key expired"
    if expires and made >= expires:
        return "the signature was made after Yubico's signing key expired"
    return ""


def _saved_key_revoked(data: bytes, sig: bytes) -> bool:
    """Whether the key copy -u saved already shows the signer revoked."""
    try:
        with open(os.path.join(local_pki_dir(), KEY_FILE), "rb") as f:
            saved = f.read()
        verify_roots(data, sig, [saved])
    except BadSignature as e:
        return e.kind == "revoked"
    except OSError:
        return False
    return False


def key_files_content() -> list[bytes]:
    """Yubico's signing key: the copy -u refreshed (if any), then the shipped one."""
    out = []
    for folder in (local_pki_dir(), bundled_pki_dir()):
        try:
            with open(os.path.join(folder, KEY_FILE), "rb") as f:
                out.append(f.read())
        except OSError:
            pass
    return out


# ---- reading and saving the files ---------------------------------------------------------


def _read_folder(folder: str) -> tuple[Pki | None, str]:
    """A folder's roots and intermediates, if Yubico's signature of the roots checks out:
    (Pki or None, problem or '')."""
    roots_path = os.path.join(folder, ROOTS_FILE)
    inter_path = os.path.join(folder, INTERMEDIATES_FILE)
    if not os.path.exists(roots_path):
        return None, ""
    try:
        with open(roots_path, "rb") as f:
            roots_data = f.read()
        sig = b""
        if os.path.exists(os.path.join(folder, SIG_FILE)):
            with open(os.path.join(folder, SIG_FILE), "rb") as f:
                sig = f.read()
        inter_text = ""
        if os.path.exists(inter_path):
            with open(inter_path, encoding="ascii") as f:
                inter_text = f.read()
        roots_text = roots_data.decode("ascii")
    except (OSError, UnicodeDecodeError) as e:
        return None, f"{roots_path}: {e}"
    try:
        signed = verify_roots(roots_data, sig)
    except BadSignature as e:
        return None, f"{folder}: {e}"
    pki, problem = check_pki(roots_text, inter_text)
    if problem:
        return None, f"{folder}: {problem}"
    pki.signed = signed
    return pki, ""


def _union(a: list[x509.Certificate], b: list[x509.Certificate]) -> list[x509.Certificate]:
    seen = fingerprints(a)
    return list(a) + [c for c in b if not fingerprints([c]) <= seen]


def load_pki() -> Pki:
    """The certificates shipped with keydash, plus any that -u downloaded later.

    Both together: a copy -u saved long ago must not hide newer certificates that a
    later keydash release ships, and a download cannot narrow what keydash trusts.
    Each copy counts only if Yubico's signature of its roots checks out; a local copy
    that fails is left out and named in `local_problem`.
    """
    bundled, p1 = _read_folder(bundled_pki_dir())
    local, p2 = _read_folder(local_pki_dir())
    if bundled is None and local is None:
        return Pki(error="; ".join(p for p in (p1, p2) if p)
                   or "Yubico's root certificates are missing", local_problem=p2)
    if local is None:
        bundled.origin, bundled.folder, bundled.local_problem = (
            "bundled", bundled_pki_dir(), p2)
        return bundled
    if bundled is None:
        local.origin, local.folder = "local", local_pki_dir()
        return local
    return Pki(_union(bundled.roots, local.roots),
               _union(bundled.intermediates, local.intermediates),
               "bundled + local", local_pki_dir(), signed=local.signed)


def _write_staged(folder: str, files: list[tuple[str, bytes]]) -> None:
    """Write every file in full (and fsync it) before any of them replaces the old one."""
    os.makedirs(folder, exist_ok=True)
    staged = []
    for name, body in files:
        tmp = os.path.join(folder, f".{name}.tmp")
        with open(tmp, "wb") as f:
            f.write(body)
            f.flush()
            os.fsync(f.fileno())
        staged.append((tmp, os.path.join(folder, name)))
    for tmp, dest in staged:
        os.replace(tmp, dest)


def save_pki(roots_data: bytes, sig: bytes, inter_text: str, folder: str | None = None,
             source: str = PKI_BASE_URL, keys: Iterable[bytes] | None = None) -> str:
    """Save a checked download. The roots file is saved byte for byte with Yubico's
    signature, so every later load checks it again. The intermediates (which Yubico
    does not sign) are re-encoded as PEM, so stray text cannot break the file."""
    verify_roots(roots_data, sig, keys)
    try:
        roots_text = roots_data.decode("ascii")
    except UnicodeDecodeError as e:
        raise ValueError(f"{ROOTS_FILE} is not plain text") from e
    pki, problem = check_pki(roots_text, inter_text)
    if problem:
        raise ValueError(problem)
    day = datetime.date.today().isoformat()
    inter = f"# Downloaded by keydash -u from {source}{INTERMEDIATES_FILE} on {day}\n"
    inter += "".join(c.public_bytes(Encoding.PEM).decode("ascii") for c in pki.intermediates)
    folder = folder or local_pki_dir()
    _write_staged(folder, [(ROOTS_FILE, roots_data), (SIG_FILE, sig),
                           (INTERMEDIATES_FILE, inter.encode("ascii"))])
    return folder


# ---- -u: download, check the signature, save ---------------------------------------------


@dataclass
class PkiUpdate:
    ok: bool
    rows: list[tuple[str, str, str]] = field(default_factory=list)  # (level, label, text)
    message: str = ""
    changed: bool = False


def update_pki(fetch: Callable[[str], bytes], base: str = PKI_BASE_URL,
               key_url: str = KEY_URL) -> PkiUpdate:
    """Download Yubico's roots, their signature and the intermediates, plus a fresh copy
    of Yubico's signing key; save them only if the signature checks out.

    `fetch(url)` returns the bytes at url or raises OSError.
    """
    up = PkiUpdate(False)
    kept = "kept the certificates in use"
    try:
        roots_data = fetch(base + ROOTS_FILE)
        sig = fetch(base + SIG_FILE)
        inter_text = fetch(base + INTERMEDIATES_FILE).decode("utf-8", "replace")
    except OSError as e:
        up.rows.append(("warn", "download", f"could not read {base}: {e}; {kept}"))
        up.message = "Yubico's certificates were not updated"
        return up

    # A newer copy of the signing key (new subkeys, or a revocation). It is trusted
    # only for what its own fingerprint is, so any key server will do.
    new_key = b""
    try:
        new_key = fetch(key_url)
    except OSError as e:
        up.rows.append(("warn", "signing key", f"could not refresh it ({e}); using the "
                                               "saved copy"))
    signed = ""
    try:
        if new_key:
            saved = key_files_content()
            alone = ""
            try:
                alone = verify_roots(roots_data, sig, [new_key])
            except BadSignature as e:
                if e.kind == "revoked" and not _saved_key_revoked(roots_data, sig):
                    # Keep the revocation, so later loads refuse what the key signed. A
                    # saved copy that already shows one is never replaced.
                    _write_staged(local_pki_dir(), [(KEY_FILE, new_key)])
                if e.kind in ("bad", "revoked", "nogpgv"):
                    raise
                up.rows.append(("warn", "signing key",
                                f"the copy from {key_url} could not be used ({e}); "
                                "using the saved copy"))
            if alone:
                # Checked with the saved copies too: a revocation already saved still
                # wins, and then the download (perhaps an older copy) is not saved.
                signed = verify_roots(roots_data, sig, [new_key] + saved)
                if new_key not in saved:
                    _write_staged(local_pki_dir(), [(KEY_FILE, new_key)])
                    up.rows.append(("good", "signing key",
                                    f"refreshed {spaced(YUBICO_SIGNER)} from {key_url}"))
        if not signed:
            signed = verify_roots(roots_data, sig)
    except BadSignature as e:
        up.rows.append(("bad", "signature", f"{e}; {kept}"))
        up.message = "Yubico's certificates were not updated"
        return up
    except OSError as e:
        up.rows.append(("bad", "signing key", f"could not save it: {e}"))
        up.message = "Yubico's certificates were not updated"
        return up
    up.rows.append(("good", "signature", signed))

    try:
        roots_text = roots_data.decode("ascii")
    except UnicodeDecodeError:
        roots_text = ""
    fresh, problem = check_pki(roots_text, inter_text)
    if problem:
        up.rows.append(("bad", "download", f"not usable ({problem}); {kept}"))
        up.message = "Yubico's certificates were not updated"
        return up

    current = load_pki()
    count = f"{len(fresh.roots)} roots, {len(fresh.intermediates)} intermediates"
    have = fingerprints(current.roots + current.intermediates)
    added = [c for c in fresh.roots + fresh.intermediates if not fingerprints([c]) <= have]
    listed = fingerprints(fresh.roots + fresh.intermediates)
    for c in current.roots + current.intermediates:
        if not fingerprints([c]) <= listed:
            up.rows.append(("warn", "unlisted", f"{name_of(c)} is no longer in Yubico's "
                                                "files; keydash still trusts it until an "
                                                "update drops it"))
    if current.local_problem:
        up.rows.append(("warn", "replaced", f"the saved copy did not check out "
                                            f"({current.local_problem})"))
    if not added and not current.local_problem:
        up.ok = True
        up.rows.append(("good", "in use", f"up to date ({count}, {current.origin} copy)"))
        up.message = "Yubico's certificates are up to date."
        return up
    for c in added:
        up.rows.append(("good", "added", name_of(c)))
    try:
        folder = save_pki(roots_data, sig, inter_text, source=base)
    except (OSError, ValueError, BadSignature) as e:
        up.rows.append(("bad", "saved", str(e)))
        up.message = "Yubico's certificates were not updated"
        return up
    up.ok = up.changed = True
    up.rows.append(("good", "saved", f"{folder} ({count})"))
    up.message = "Yubico's certificates updated."
    return up


def fingerprints(certs: Iterable[x509.Certificate]) -> set[str]:
    return {hashlib.sha256(c.public_bytes(Encoding.DER)).hexdigest() for c in certs}


# ---- chains ------------------------------------------------------------------------------


def name_of(cert: x509.Certificate) -> str:
    cns = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    return str(cns[0].value) if cns else cert.subject.rfc4514_string()


def _issued_by(child: x509.Certificate, parent: x509.Certificate) -> bool:
    try:
        child.verify_directly_issued_by(parent)
        return True
    except Exception:  # noqa: BLE001 - wrong issuer, bad signature, unsupported key
        return False


def _is_ca(cert: x509.Certificate) -> bool:
    try:
        return bool(cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS)
                    .value.ca)
    except x509.ExtensionNotFound:
        return False


def _path_len(cert: x509.Certificate) -> int | None:
    try:
        return cert.extensions.get_extension_for_oid(
            ExtensionOID.BASIC_CONSTRAINTS).value.path_length
    except x509.ExtensionNotFound:
        return None


# Which Yubico CAs may issue each kind of attestation (by common name; these come
# from Yubico's own files, so the names can be trusted).
_KIND_ISSUER = {"fido": ("FIDO", "U2F"), "piv": ("PIV",)}
_KIND_ROOT = {"fido": ("FIDO Root", "U2F Root", "Attestation Root"),
              "piv": ("PIV Root", "Attestation Root")}


def build_chain(leaf: x509.Certificate, device: list[x509.Certificate], pki: Pki,
                kind: str, now: datetime.datetime | None = None) -> list[x509.Certificate]:
    """The path from `leaf` to one of Yubico's roots; ValueError says why there is none.

    Every issuer on the path, including `device` certificates the key gave (the PIV
    attestation certificate from slot F9), must be a certificate authority allowed
    to have that many CAs below it (pathLenConstraint), and valid today. `kind`
    ("fido" or "piv") limits which Yubico CAs may vouch for the leaf: a PIV or
    OpenPGP certificate from a genuine key must not lend its trust to a FIDO2 leaf.
    """
    now = now or datetime.datetime.now(datetime.UTC)
    pool = list(device) + list(pki.intermediates)
    chain = [leaf]
    cur = leaf
    root = None
    for _ in range(8):
        root = next((r for r in pki.roots if _issued_by(cur, r)), None)
        if root is not None:
            chain.append(root)
            break
        nxt = next((c for c in pool if c not in chain and _issued_by(cur, c)), None)
        if nxt is None:
            raise ValueError(f"nothing signed {name_of(cur)} that leads to a Yubico root")
        chain.append(nxt)
        cur = nxt
    if root is None:
        raise ValueError("the chain is too long")
    for i, c in enumerate(chain):
        if not c.not_valid_before_utc <= now <= c.not_valid_after_utc:
            raise ValueError(f"{name_of(c)} is not valid today")
        if i == 0:
            continue
        if not _is_ca(c):
            raise ValueError(f"{name_of(c)} signed {name_of(chain[i - 1])} but is not a "
                             "certificate authority")
        limit = _path_len(c)
        if limit is not None and i - 1 > limit:
            raise ValueError(f"{name_of(c)} may not have {i - 1} certificate authorities "
                             "below it")
    vouching = chain[2] if kind == "piv" else chain[1]  # PIV: leaf <- F9 <- PIV CA
    if kind == "piv" and (len(chain) < 3 or chain[1] not in device):
        raise ValueError("the attestation is not signed by the key's own attestation "
                         "certificate (slot F9)")
    if not any(w in name_of(vouching) for w in _KIND_ISSUER[kind]):
        raise ValueError(f"{name_of(vouching)} does not issue {kind.upper()} attestations")
    if not any(w in name_of(root) for w in _KIND_ROOT[kind]):
        raise ValueError(f"{name_of(root)} is not a Yubico {kind.upper()} root")
    return chain


# ---- FIDO2 -------------------------------------------------------------------------------


def yubico_fido_devices() -> list:
    """Yubico's FIDO HID devices (fido2.hid.CtapHidDevice)."""
    from fido2.hid import CtapHidDevice

    return [d for d in CtapHidDevice.list_devices() if d.descriptor.vid == YUBICO_VID]


def fido_check(pki: Pki, pin: str | None = None,
               devices: Callable[[], list] = yubico_fido_devices,
               on_touch: Callable[[], None] | None = None,
               ctap_for: Callable | None = None, firmware: tuple[int, ...] | None = None,
               event=None, client_pin_for: Callable | None = None) -> Verdict:
    """Make a throwaway credential and check its attestation.

    Raises NeedPin when the key wants its PIN first, CannotCheck when FIDO2 cannot
    be used here. The credential is not discoverable, so nothing is saved on the key.
    """
    from fido2.attestation import Attestation, UnsupportedType
    from fido2.ctap import CtapError
    from fido2.ctap2 import Ctap2
    from fido2.ctap2.pin import ClientPin

    try:
        found = devices()
    except Exception as e:  # noqa: BLE001 - permissions, no hidraw, library errors
        raise CannotCheck(f"cannot open the FIDO interface: {e}") from e
    if not found:
        raise CannotCheck("no YubiKey FIDO interface found (is FIDO2 turned on over USB?)")
    if len(found) > 1:
        raise CannotCheck("more than one YubiKey is plugged in; keep only this one in")
    dev = found[0]
    try:
        ctap = (ctap_for or Ctap2)(dev)
        info = ctap.info
        options = info.options or {}
        reported = getattr(info, "firmware_version", 0) or 0
        if firmware and reported:
            seen = (reported >> 16, (reported >> 8) & 0xFF, reported & 0xFF)
            if seen != tuple(firmware[:3]):
                raise CannotCheck("the FIDO2 device is not the selected key (it reports "
                                  f"firmware {'.'.join(map(str, seen))}); plug in only "
                                  "the key to check")
        cdh = os.urandom(32)
        pin_uv_param = pin_uv_protocol = None
        if options.get("clientPin") and not options.get("makeCredUvNotRqd"):
            if pin is None:
                raise NeedPin()
        if pin is not None:
            client_pin = (client_pin_for or ClientPin)(ctap)
            token = client_pin.get_pin_token(pin, ClientPin.PERMISSION.MAKE_CREDENTIAL,
                                             RP_ID)
            pin_uv_param = client_pin.protocol.authenticate(token, cdh)
            pin_uv_protocol = client_pin.protocol.VERSION
        if on_touch:
            on_touch()
        try:
            resp = ctap.make_credential(
                cdh, {"id": RP_ID, "name": "keydash genuineness check"},
                {"id": os.urandom(16), "name": "keydash", "displayName": "keydash"},
                [{"type": "public-key", "alg": -7}], options={"rk": False},
                pin_uv_param=pin_uv_param, pin_uv_protocol=pin_uv_protocol, event=event)
        except CtapError as e:
            if e.code == CtapError.ERR.PUAT_REQUIRED and pin is None:
                raise NeedPin() from e
            raise
    except (NeedPin, CannotCheck):
        raise
    except Exception as e:  # noqa: BLE001 - CtapError, wrong PIN, timeouts
        # Not a verdict on the key: the check did not get as far as an attestation.
        raise CannotCheck(_fido_error(e)) from e
    finally:
        try:
            dev.close()
        except Exception:  # noqa: BLE001
            pass
    aaguid = ""
    if resp.auth_data.credential_data is not None:
        aaguid = str(resp.auth_data.credential_data.aaguid)
    try:
        result = Attestation.for_type(resp.fmt)().verify(resp.att_stmt, resp.auth_data, cdh)
    except UnsupportedType:
        return Verdict(False, "FIDO2", detail=f"the key used an unknown attestation "
                                              f"format ({resp.fmt})")
    except Exception as e:  # noqa: BLE001 - InvalidSignature, InvalidData
        return Verdict(False, "FIDO2", detail=f"the attestation does not check out: {e}")
    if not result.trust_path:
        return Verdict(False, "FIDO2", detail=f"the key gave no attestation certificate "
                                              f"(format {resp.fmt})")
    # Only the leaf counts. Other certificates the key sends are ignored: the chain
    # above the leaf comes from Yubico's files alone.
    try:
        leaf = x509.load_der_x509_certificate(result.trust_path[0])
    except ValueError as e:
        return Verdict(False, "FIDO2", detail=f"the attestation certificate does not parse: {e}")
    verdict = _judge("FIDO2", "fido", leaf, [], pki, f"AAGUID {aaguid}" if aaguid else "")
    verdict.fresh = verdict.genuine  # it signed keydash's random client data
    return verdict


def _fido_error(e: Exception) -> str:
    text = str(e) or e.__class__.__name__
    if "PIN_INVALID" in text:
        return "the FIDO2 PIN is wrong"
    if "PIN_BLOCKED" in text or "PIN_AUTH_BLOCKED" in text:
        return "the FIDO2 PIN is blocked"
    # Nobody touched the key before it gave up: firmware 5.7 answers OPERATION_DENIED,
    # firmware 5.2 ACTION_TIMEOUT (USER_ACTION_TIMEOUT contains it too).
    if any(c in text for c in ("ACTION_TIMEOUT", "KEEPALIVE_CANCEL", "OPERATION_DENIED")):
        return "the key was not touched in time (or the touch was refused)"
    return f"the key did not make a credential: {text}"


# ---- PIV ---------------------------------------------------------------------------------


def piv_check(run: Callable[..., object], slots: list[str], pki: Pki,
              pin: str | None = None) -> Verdict:
    """Attest the first slot whose key was made on the key; with the PIV PIN, also have
    that key sign a fresh challenge.

    `run(*args, secret=None)` runs ykman for this key and returns its RunResult. Slots
    holding an imported key cannot be attested; they are skipped. Without a PIN, a
    checked-out attestation raises NeedPivPin.
    """
    if not slots:
        raise CannotCheck("no PIV slot holds a key that could be attested")
    with tempfile.TemporaryDirectory(prefix="keydash-") as tmp:
        f9 = os.path.join(tmp, "f9.pem")
        res = run("piv", "certificates", "export", "f9", f9)
        if not getattr(res, "ok", False):
            raise CannotCheck("cannot read the PIV attestation certificate (slot F9): "
                              f"{res.message()}")
        device = _read_pem(f9)
        if not device:
            raise CannotCheck("slot F9 holds no attestation certificate")
        tried, unproven = [], []
        for slot in slots:
            out = os.path.join(tmp, f"{slot}.pem")
            res = run("piv", "keys", "attest", slot, out)
            leaf = _read_pem(out) if getattr(res, "ok", False) else []
            if not leaf:
                tried.append(slot.upper())
                continue
            method = f"PIV slot {slot.upper()}"
            verdict = _judge(method, "piv", leaf[0], device[:1], pki)
            if not verdict.genuine:
                return verdict
            if pin is None:
                raise NeedPivPin(Verdict(True, method, verdict.chain, PIV_CAVEAT))
            why = _piv_prove(run, slot, leaf[0], pin, tmp)
            if why is None:
                verdict.fresh = True
                return verdict
            if isinstance(why, Verdict):
                return why
            unproven.append(f"{slot.upper()}: {why}")
            if "PIN" in why or "blocked" in why:
                break  # another try would only use up more PIN retries
    if unproven:
        raise CannotCheck("the attestation checks out, but the key could not sign a "
                          f"challenge ({'; '.join(unproven)})")
    raise CannotCheck(f"no PIV key was generated on the key (tried {', '.join(tried)}; "
                      "an imported key cannot be attested)")


def _piv_prove(run: Callable[..., object], slot: str, leaf: x509.Certificate, pin: str,
               tmp: str) -> str | Verdict | None:
    """Have the slot's key sign a certificate request naming a random challenge, and
    check the signature against the attested public key. None when it checks out; a
    reason (str) when the key could not sign; a failed Verdict when the signature is
    wrong. ykman only writes the request to a file; nothing changes on the key."""
    challenge = secrets.token_hex(16)
    subject = f"CN=keydash challenge {challenge}"
    pub = os.path.join(tmp, f"{slot}-pub.pem")
    csr_path = os.path.join(tmp, f"{slot}.csr")
    with open(pub, "wb") as f:
        f.write(leaf.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
    res = run("piv", "certificates", "request", "--subject", subject, slot, pub, csr_path,
              secret=[pin])
    if not getattr(res, "ok", False):
        return res.message() or "ykman could not make the request"
    method = f"PIV slot {slot.upper()}"
    try:
        with open(csr_path, "rb") as f:
            csr = x509.load_pem_x509_csr(f.read())
        signed_ok = csr.is_signature_valid
    except (OSError, ValueError) as e:
        return Verdict(False, method, [name_of(leaf)],
                       f"the signed challenge does not parse: {e}")
    spki = PublicFormat.SubjectPublicKeyInfo
    same_key = (csr.public_key().public_bytes(Encoding.DER, spki)
                == leaf.public_key().public_bytes(Encoding.DER, spki))
    cns = csr.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    if not (signed_ok and same_key and cns and cns[0].value == subject[3:]):
        return Verdict(False, method, [name_of(leaf)],
                       "the key's signature of the challenge does not match the attested key")
    return None


def _read_pem(path: str) -> list[x509.Certificate]:
    try:
        with open(path, encoding="ascii") as f:
            return parse_pem_certs(f.read())
    except (OSError, UnicodeDecodeError, ValueError):
        return []


def _judge(method: str, kind: str, leaf: x509.Certificate, device: list[x509.Certificate],
           pki: Pki, detail: str = "") -> Verdict:
    try:
        chain = build_chain(leaf, device, pki, kind)
    except ValueError as e:
        return Verdict(False, method, [name_of(leaf)], str(e))
    return Verdict(True, method, [name_of(c) for c in chain], detail)
