# SPDX-License-Identifier: GPL-3.0-or-later
"""Yubico's OpenPGP signature of its root certificates: checked with gpgv on every
load and before -u saves anything. Test keys stand in for Yubico's."""

import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from genuine_helpers import (  # noqa: E402
    _gpg,
    default_signer,
    late_signature,
    make_cert,
    make_pki,
    make_signer,
    new_key,
    pem,
    revoke,
)

import ykgenuine  # noqa: E402

ROOT = os.path.dirname(HERE)
BUNDLED = os.path.join(ROOT, "pki")


def read(name):
    with open(os.path.join(BUNDLED, name), "rb") as f:
        return f.read()


@pytest.fixture
def data(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "data"))
    return tmp_path / "data" / "keydash" / "pki"


# ---- the shipped files ---------------------------------------------------------------------


def test_the_shipped_roots_carry_yubicos_signature():
    signed = ykgenuine.verify_roots(read("yubico-ca-certs.txt"), read("yubico-ca-certs.txt.sig"),
                                    [read("yubico-signing-key.asc")])
    assert "57A9 DEED 4C6D 962A 923B B691 816F 3ED9 9921 835E" in signed


def test_only_yubicos_fingerprint_is_pinned():
    assert ykgenuine.YUBICO_SIGNER == "57A9DEED4C6D962A923BB691816F3ED99921835E"
    assert ykgenuine.KEY_URL.endswith(ykgenuine.YUBICO_SIGNER)


@pytest.mark.parametrize("change", [
    lambda d: d + b"\n",
    lambda d: d.replace(b"MII", b"MIJ", 1),
    lambda d: d + pem(make_cert("Yubico Attestation Root 9", new_key())).encode(),
])
def test_a_changed_roots_file_is_refused(change):
    with pytest.raises(ykgenuine.BadSignature) as e:
        ykgenuine.verify_roots(change(read("yubico-ca-certs.txt")),
                               read("yubico-ca-certs.txt.sig"), [read("yubico-signing-key.asc")])
    assert e.value.kind == "bad"


def test_a_missing_or_junk_signature_is_refused():
    roots = read("yubico-ca-certs.txt")
    key = read("yubico-signing-key.asc")
    for sig in (b"", b"<html>not found</html>", read("yubico-signing-key.asc")):
        with pytest.raises(ykgenuine.BadSignature) as e:
            ykgenuine.verify_roots(roots, sig, [key])
        assert e.value.kind in ("unsigned", "bad")


def test_a_signature_by_another_key_is_refused(tmp_path):
    other = make_signer(str(tmp_path / "other"))
    roots = read("yubico-ca-certs.txt")
    with pytest.raises(ykgenuine.BadSignature, match="not signed by Yubico's key"):
        ykgenuine.verify_roots(roots, other.sign(roots), [other.public])


def test_a_key_file_cannot_claim_yubicos_name(tmp_path, monkeypatch):
    """A look-alike key, even one named after Yubico's, is judged by its fingerprint."""
    monkeypatch.setattr(ykgenuine, "TRUSTED_SIGNERS", frozenset({ykgenuine.YUBICO_SIGNER}))
    fake = make_signer(str(tmp_path / "fake"))
    roots = read("yubico-ca-certs.txt")
    with pytest.raises(ykgenuine.BadSignature):
        ykgenuine.verify_roots(roots, fake.sign(roots), [fake.public, read("yubico-signing-key.asc")])


def test_a_signature_made_before_the_key_expired_still_counts(tmp_path, monkeypatch):
    old = make_signer(str(tmp_path / "old"), expired=True)
    monkeypatch.setattr(ykgenuine, "TRUSTED_SIGNERS", frozenset({old.fpr}))
    assert "signed 2020-06-01" in ykgenuine.verify_roots(b"roots\n", old.sign(b"roots\n"),
                                                         [old.public])


def test_a_revoked_key_is_refused(tmp_path, monkeypatch):
    home = str(tmp_path / "rev")
    s = make_signer(home)
    sig = s.sign(b"roots\n")
    with open(os.path.join(home, "openpgp-revocs.d", f"{s.fpr}.rev")) as f:
        cert = f.read().replace(":-----BEGIN", "-----BEGIN")
    _gpg(home, "--import", input=cert.encode())
    revoked = _gpg(home, "--armor", "--export", s.fpr)
    monkeypatch.setattr(ykgenuine, "TRUSTED_SIGNERS", frozenset({s.fpr}))
    with pytest.raises(ykgenuine.BadSignature) as e:
        ykgenuine.verify_roots(b"roots\n", sig, [revoked])
    assert e.value.kind == "revoked"


def test_without_gpgv_nothing_is_trusted(monkeypatch, data):
    monkeypatch.setattr(ykgenuine.shutil, "which", lambda name: None)
    with pytest.raises(ykgenuine.BadSignature) as e:
        ykgenuine.verify_roots(read("yubico-ca-certs.txt"), read("yubico-ca-certs.txt.sig"))
    assert e.value.kind == "nogpgv"
    p = ykgenuine.load_pki()
    assert p.error and "gpgv" in p.error and not p.roots


def test_gpgv_reads_no_keyring_of_the_users(tmp_path, monkeypatch):
    """GNUPGHOME and ~/.gnupg are never consulted: only the key keydash passes."""
    seen = []
    real = ykgenuine.subprocess.run

    def spy(argv, **kw):
        seen.append((argv, kw["env"]["GNUPGHOME"]))
        return real(argv, **kw)

    monkeypatch.setattr(ykgenuine.subprocess, "run", spy)
    monkeypatch.setenv("GNUPGHOME", str(tmp_path / "users-gnupg"))
    ykgenuine.verify_roots(read("yubico-ca-certs.txt"), read("yubico-ca-certs.txt.sig"),
                           [read("yubico-signing-key.asc")])
    argv, home = seen[0]
    assert home != str(tmp_path / "users-gnupg") and argv[argv.index("--keyring") + 1].startswith(home)


# ---- loading -------------------------------------------------------------------------------


def test_a_tampered_local_copy_is_left_out(data):
    t = make_pki(str(data))
    assert ykgenuine.load_pki().origin == "bundled + local"
    with open(data / "yubico-ca-certs.txt", "a") as f:
        f.write(pem(make_cert("Sneaky Root", new_key())))
    p = ykgenuine.load_pki()
    assert p.origin == "bundled" and "does not match" in p.local_problem
    assert ykgenuine.name_of(t.root) not in {ykgenuine.name_of(c) for c in p.roots}


def test_a_local_copy_without_its_signature_is_left_out(data):
    make_pki(str(data))
    os.remove(data / "yubico-ca-certs.txt.sig")
    p = ykgenuine.load_pki()
    assert p.origin == "bundled" and "missing" in p.local_problem


def test_a_tampered_shipped_copy_is_not_used(tmp_path, monkeypatch, data):
    import shutil

    shipped = tmp_path / "shipped"
    shutil.copytree(BUNDLED, shipped)
    with open(shipped / "yubico-ca-certs.txt", "ab") as f:
        f.write(b"\n")
    monkeypatch.setattr(ykgenuine, "bundled_pki_dir", lambda: str(shipped))
    p = ykgenuine.load_pki()
    assert p.error and "does not match" in p.error and not p.roots


def test_two_intermediates_that_vouch_for_each_other_are_refused():
    t = make_pki()
    ak, bk = new_key(), new_key()
    a_self = make_cert("Loop A", ak)
    b = make_cert("Loop B", bk, a_self, ak)
    a = make_cert("Loop A", ak, b, bk)
    _, problem = ykgenuine.check_pki(pem(t.root), pem(t.inter, a, b))
    assert "does not chain to a root" in problem


# ---- -u ------------------------------------------------------------------------------------


def site(tmp_path, roots=None, signer=None, sig=None):
    """A stand-in for developers.yubico.com/PKI/: the shipped files unless told otherwise."""
    folder = tmp_path / "site"
    folder.mkdir(exist_ok=True)
    data = read("yubico-ca-certs.txt") if roots is None else roots
    (folder / "yubico-ca-certs.txt").write_bytes(data)
    (folder / "yubico-ca-certs.txt.sig").write_bytes(
        sig if sig is not None else signer.sign(data) if signer else read("yubico-ca-certs.txt.sig"))
    (folder / "yubico-intermediate.pem").write_bytes(read("yubico-intermediate.pem"))
    return folder.as_uri() + "/"


def fetch(url):
    from urllib.parse import unquote, urlparse

    path = unquote(urlparse(url).path)
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError as e:
        raise OSError(f"no {path}") from e


KEY = "file://" + os.path.join(BUNDLED, "yubico-signing-key.asc")


def test_update_with_the_published_files_is_up_to_date(tmp_path, data):
    up = ykgenuine.update_pki(fetch, site(tmp_path), KEY)
    assert up.ok and not up.changed, up.rows
    assert ("good", "signature") == up.rows[0][:2] and "57A9 DEED" in up.rows[0][2]
    assert not data.exists()


def test_update_refuses_an_added_root_without_yubicos_signature(tmp_path, data):
    roots = read("yubico-ca-certs.txt") + pem(make_cert("Yubico Attestation Root 2",
                                                       new_key())).encode()
    up = ykgenuine.update_pki(fetch, site(tmp_path, roots=roots), KEY)
    assert not up.ok and up.rows[-1][:2] == ("bad", "signature")
    assert "does not match" in up.rows[-1][2] and not data.exists()


def test_update_refuses_a_root_signed_by_another_key(tmp_path, monkeypatch, data):
    monkeypatch.setattr(ykgenuine, "TRUSTED_SIGNERS", frozenset({ykgenuine.YUBICO_SIGNER}))
    other = make_signer(str(tmp_path / "other"))
    roots = read("yubico-ca-certs.txt") + pem(make_cert("Root 2", new_key())).encode()
    key = tmp_path / "otherkey.asc"
    key.write_bytes(other.public)
    up = ykgenuine.update_pki(fetch, site(tmp_path, roots=roots, signer=other), key.as_uri())
    assert not up.ok and "not signed by Yubico's key" in up.rows[-1][2]
    assert not data.exists()


def test_update_saves_a_new_signed_root(tmp_path, data):
    t = make_pki()
    signer = default_signer()
    key = tmp_path / "key.asc"
    key.write_bytes(signer.public)
    roots = read("yubico-ca-certs.txt") + pem(t.root).encode()
    up = ykgenuine.update_pki(fetch, site(tmp_path, roots=roots, signer=signer), key.as_uri())
    assert up.ok and up.changed, up.rows
    assert ("good", "added", ykgenuine.name_of(t.root)) in up.rows
    assert (data / "yubico-ca-certs.txt").read_bytes() == roots
    assert (data / "yubico-signing-key.asc").read_bytes() == signer.public  # refreshed
    p = ykgenuine.load_pki()
    assert p.origin == "bundled + local" and ykgenuine.name_of(t.root) in {
        ykgenuine.name_of(c) for c in p.roots}


def test_update_replaces_a_local_copy_that_no_longer_checks_out(tmp_path, data):
    make_pki(str(data))
    (data / "yubico-ca-certs.txt.sig").write_bytes(b"")
    up = ykgenuine.update_pki(fetch, site(tmp_path), KEY)
    assert up.ok and up.changed, up.rows
    assert any(r[1] == "replaced" for r in up.rows)
    assert ykgenuine.load_pki().local_problem == ""


def test_update_without_the_key_server_uses_the_saved_key(tmp_path, data):
    up = ykgenuine.update_pki(fetch, site(tmp_path), "file:///nowhere/key.asc")
    assert up.ok and up.rows[0][:2] == ("warn", "signing key")


def test_a_junk_key_download_is_not_saved(tmp_path, data):
    junk = tmp_path / "junk.asc"
    junk.write_text("<html>rate limited</html>")
    up = ykgenuine.update_pki(fetch, site(tmp_path), junk.as_uri())
    assert up.ok and not (data / "yubico-signing-key.asc").exists()


def test_a_revoked_key_download_stops_the_update(tmp_path, monkeypatch, data):
    home = str(tmp_path / "rev")
    s = make_signer(home)
    roots = read("yubico-ca-certs.txt")
    sig = s.sign(roots)
    with open(os.path.join(home, "openpgp-revocs.d", f"{s.fpr}.rev")) as f:
        _gpg(home, "--import", input=f.read().replace(":-----BEGIN", "-----BEGIN").encode())
    key = tmp_path / "revoked.asc"
    key.write_bytes(_gpg(home, "--armor", "--export", s.fpr))
    (data).mkdir(parents=True)
    (data / "yubico-signing-key.asc").write_bytes(s.public)  # the old, unrevoked copy
    monkeypatch.setattr(ykgenuine, "TRUSTED_SIGNERS", frozenset({s.fpr}))
    up = ykgenuine.update_pki(fetch, site(tmp_path, sig=sig), key.as_uri())
    assert not up.ok and "revoked" in up.rows[-1][2]


def test_update_saves_a_reissued_certificate_with_the_same_name(tmp_path, data):
    """Same common name, new key: compared by fingerprint, so it is saved."""
    signer = default_signer()
    key = tmp_path / "key.asc"
    key.write_bytes(signer.public)
    root = make_cert("Yubico Attestation Root 1", new_key())
    roots = read("yubico-ca-certs.txt") + pem(root).encode()
    up = ykgenuine.update_pki(fetch, site(tmp_path, roots=roots, signer=signer), key.as_uri())
    assert ("good", "added", "Yubico Attestation Root 1") in up.rows, up.rows
    assert ykgenuine.fingerprints([root]) <= ykgenuine.fingerprints(ykgenuine.load_pki().roots)


# ---- revocation and expiry (from review) ---------------------------------------------------


def test_a_revocation_in_any_copy_of_the_key_wins(tmp_path, monkeypatch):
    """An old copy saved before the revocation cannot outvote the revoked copy."""
    s = make_signer(str(tmp_path / "s"))
    sig = s.sign(b"roots\n")
    old = s.public
    monkeypatch.setattr(ykgenuine, "TRUSTED_SIGNERS", frozenset({s.fpr}))
    revoked = revoke(s)
    for order in ([old, revoked], [revoked, old]):
        with pytest.raises(ykgenuine.BadSignature) as e:
            ykgenuine.verify_roots(b"roots\n", sig, order)
        assert e.value.kind == "revoked"


def test_a_revoked_key_download_is_kept_so_later_loads_refuse(tmp_path, monkeypatch, data):
    s = make_signer(str(tmp_path / "s"))
    monkeypatch.setattr(ykgenuine, "TRUSTED_SIGNERS", frozenset({s.fpr}))
    make_pki(str(data))  # a local copy, signed by the default signer...
    t = make_pki()
    from genuine_helpers import write_signed_pki

    write_signed_pki(t, data, s)  # ...now re-signed by s, whose key is saved there
    assert ykgenuine.load_pki().origin == "local"
    roots = (data / "yubico-ca-certs.txt").read_bytes()
    sig = s.sign(roots)  # made before the revocation
    key = tmp_path / "revoked.asc"
    key.write_bytes(revoke(s))
    up = ykgenuine.update_pki(fetch, site(tmp_path, roots=roots, sig=sig), key.as_uri())
    assert not up.ok and "revoked" in up.rows[-1][2]
    assert (data / "yubico-signing-key.asc").read_bytes() == key.read_bytes()
    p = ykgenuine.load_pki()
    assert "revoked" in (p.error + p.local_problem)
    assert ykgenuine.name_of(t.root) not in {ykgenuine.name_of(c) for c in p.roots}


def test_a_signature_made_after_the_key_expired_is_refused(tmp_path, monkeypatch):
    fpr, public, sig = late_signature(str(tmp_path / "late"), b"roots\n")
    monkeypatch.setattr(ykgenuine, "TRUSTED_SIGNERS", frozenset({fpr}))
    with pytest.raises(ykgenuine.BadSignature, match="made after Yubico's signing key expired"):
        ykgenuine.verify_roots(b"roots\n", sig, [public])


def test_an_expired_key_without_gpg_is_refused(tmp_path, monkeypatch):
    old = make_signer(str(tmp_path / "old"), expired=True)
    sig = old.sign(b"roots\n")
    monkeypatch.setattr(ykgenuine, "TRUSTED_SIGNERS", frozenset({old.fpr}))
    real = ykgenuine.shutil.which
    monkeypatch.setattr(ykgenuine.shutil, "which",
                        lambda name: None if name == "gpg" else real(name))
    with pytest.raises(ykgenuine.BadSignature, match="gpg"):
        ykgenuine.verify_roots(b"roots\n", sig, [old.public])


def test_a_key_download_that_verifies_nothing_is_reported(tmp_path, data):
    other = make_signer(str(tmp_path / "other"))
    key = tmp_path / "other.asc"
    key.write_bytes(other.public)
    up = ykgenuine.update_pki(fetch, site(tmp_path), key.as_uri())
    assert up.ok and ("warn", "signing key") == up.rows[0][:2] and "saved copy" in up.rows[0][2]
    assert not (data / "yubico-signing-key.asc").exists()


def test_an_older_key_download_cannot_undo_a_saved_revocation(tmp_path, monkeypatch, data):
    s = make_signer(str(tmp_path / "s"))
    monkeypatch.setattr(ykgenuine, "TRUSTED_SIGNERS", frozenset({s.fpr}))
    t = make_pki()
    from genuine_helpers import write_signed_pki

    roots = write_signed_pki(t, data, s)
    sig = s.sign(roots)
    stale = s.public
    revoked = revoke(s)
    (data / "yubico-signing-key.asc").write_bytes(revoked)  # an earlier -u kept this
    key = tmp_path / "stale.asc"
    key.write_bytes(stale)
    up = ykgenuine.update_pki(fetch, site(tmp_path, roots=roots, sig=sig), key.as_uri())
    assert not up.ok and "revoked" in up.rows[-1][2]
    assert (data / "yubico-signing-key.asc").read_bytes() == revoked  # not overwritten


def test_a_saved_revocation_is_never_replaced(tmp_path, monkeypatch, data):
    """Even by another download that also shows a revocation."""
    s = make_signer(str(tmp_path / "s"))
    monkeypatch.setattr(ykgenuine, "TRUSTED_SIGNERS", frozenset({s.fpr}))
    t = make_pki()
    from genuine_helpers import write_signed_pki

    roots = write_signed_pki(t, data, s)
    sig = s.sign(roots)
    revoked = revoke(s)
    saved = revoked + b"\n"  # the same revocation, different bytes
    (data / "yubico-signing-key.asc").write_bytes(saved)
    key = tmp_path / "revoked.asc"
    key.write_bytes(revoked)
    up = ykgenuine.update_pki(fetch, site(tmp_path, roots=roots, sig=sig), key.as_uri())
    assert not up.ok and (data / "yubico-signing-key.asc").read_bytes() == saved
