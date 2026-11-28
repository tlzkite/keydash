# keydash

A terminal dashboard for YubiKeys on Linux, built on top of `ykman`.

It shows what is on each key, generates OATH codes, checks the firmware against
Yubico's published security advisories, and changes a key only when you ask:
PINs and passwords, OATH accounts and passkeys, PIV keys and certificates, OTP
slots, OpenPGP touch policies, which applications are on, and per-application
resets.

keydash is an independent project. It is not affiliated with or endorsed by
Yubico. YubiKey is a trademark of Yubico AB.

## What it shows

- Keys: every connected YubiKey in a sidebar. Plugging or unplugging a key is
  picked up automatically.
- Overview: model, serial, firmware, form factor, which applications are on
  over USB and NFC, and a security checkup (default PIV PIN/PUK/management key,
  missing FIDO2 PIN, low retry counters, blocked PINs, expiring certificates).
  A "Fix these" button opens the actions that resolve the checkup's findings.
- Firmware advisories: every published Yubico security advisory that matches
  the key's model and firmware, labeled with Yubico's own severity (or "Not
  rated" when Yubico gives none), followed by the CVSS base score from NIST's
  National Vulnerability Database, for example
  `CVSS 3.1: 5.3 MEDIUM (NVD, scored by NIST)`. Each shows two lines: the
  label, ID, CVE, title and score, then what it affects and the fixed version.
  `enter`, `space` or a click shows every CVSS score with its vector, when it
  matters and what to do; the same again
  collapses it. YubiKey firmware cannot be updated, so the advice is a
  mitigation or a newer key.
- Checkup levels: keydash's own view of the key's setup, FAIL (a
  problem), WARN (worth fixing) and INFO (a note). A matching advisory always
  counts as a warning but keeps Yubico's label.
- OATH: live TOTP codes with a countdown, a large display of the selected code,
  filtering, and copy to the clipboard. Touch-required and HOTP accounts are
  generated on demand (enter makes a new HOTP code, c copies the one shown). Password-protected OATH can be unlocked for the session.
- FIDO2: PIN status, retries, storage left, and the passkeys stored on the key
  (needs the FIDO2 PIN).
- PIV: PIN and PUK retries, management key type, default-credential warnings,
  and each slot's key type, certificate subject, issuer and expiry.
- OpenPGP: retry counters, signature PIN policy, KDF, and touch policies.
- OTP: whether slot 1 (short touch) and slot 2 (long touch) are programmed.
- HSM Auth: management key retries and stored credentials.

## Changing a key

Press `a` for the actions on the current tab. On Overview it lists every action
except the resets and those for a selected row (rename, delete, new
certificate), with the checkup's recommendations first.

| Action | Notes |
|---|---|
| Set or change the FIDO2 PIN | Needed to list or delete passkeys. |
| Change the PIV PIN and PUK | The defaults (123456 and 12345678) are filled in when still in use, and refused as new values. |
| Protect the PIV management key | Replaces it with a random key stored on the YubiKey and unlocked by the PIV PIN (`ykman piv access change-management-key --protect`). |
| Set or change the OATH password | Codes then need the password in every app. |
| Delete a FIDO2 passkey | List passkeys (`p`), select one, type its site name to confirm, then enter the FIDO2 PIN. |
| Reset the PIV PIN with the PUK | For a blocked or forgotten PIN; the PIN's retry counter starts over. |
| Turn applications on or off | Overview, per application and per USB/NFC. Data is kept. The dialog lists each change and its effect (passkeys, gpg/smart card, OTP typing, NFC); at least one application stays on over USB. A USB interface change restarts the key, and the app waits and reloads it. With a configuration lock code, the code is sent on stdin, never on the command line. |
| Program an OTP slot | Slot 1 (short touch) or 2 (long touch): static password (typed or generated, with keyboard layout), challenge-response (generated or own key, optional touch), HOTP, or Yubico OTP (generated IDs and key, shown once, for upload at upload.yubico.com). Secrets and access codes go to ykman on stdin. Replacing a programmed slot asks you to type its name. |
| Delete or swap OTP slots | Deleting asks you to type "Slot 1" or "Slot 2"; a refused delete offers to retry with the slot's access code. ykman cannot send an access code with a swap, so protected slots cannot be swapped. |
| Reset an application | OATH, FIDO2, PIV, OpenPGP or HSM Auth, from the red button on its tab. You type the key's serial to confirm; the dialog lists what is erased and what stops working (for OpenPGP: gpg signing and decryption with this key). A FIDO2 reset needs that key to be the only one plugged in, then an unplug, plug and touch. ykman resets whichever single key is plugged back in, so plug in only that same key; keydash names its serial in the dialog and warns afterward if a different key came back. A key is never reset without a touch. |
| Add an OATH account | Paste the site's `otpauth://` link to fill in every field, or type issuer, name and secret; TOTP or HOTP, 6 to 8 digits, SHA1/256/512, period or counter, optional touch. The secret goes to ykman on stdin, not on its command line (which `ykman oath accounts uri` would do). Replacing an existing account asks you to type its name. |
| Generate a PIV key | PIV tab. Slot 9A (logins), 9C (signing), 9D (encryption), 9E (door readers) or 82-95 (old encryption keys); key type (only those the firmware can make; Ed25519, X25519 and RSA 3072/4096 need 5.7), PIN and touch policy. Then a self-signed certificate, a certificate request (CSR) saved to a file for your CA, or none. The private key never leaves the YubiKey. Replacing a slot's key asks you to type the slot (such as 9A). |
| New PIV certificate for a key | Select a slot: a self-signed certificate or a CSR for the key already there, for example to renew an expired certificate. |
| Import a PIV certificate | A PEM or DER certificate file, such as the one your CA signed from the CSR; ykman checks that it matches the slot's private key (`--verify`). |
| Delete a PIV certificate or key | Select a slot and type its name to confirm. Deleting a key needs firmware 5.7 or later. |
| Set OpenPGP touch policies | OpenPGP tab: Off, On, Cached (15 seconds) or a fixed version of either, per key (signature, encryption, authentication, attestation). Fixed policies ask for confirmation, since they stay until the key is replaced. The Admin PIN goes to ykman on stdin. |
| Rename an OATH account | Issuer and name; needs firmware 5.3 or later. |
| Delete an OATH account | Asks you to type the account's name. |

### Safety

- Each dialog names the key it will change. Writes always target the key by
  serial, and are refused for a key with no visible serial while other keys are
  connected.
- New values are typed twice. Nothing is sent until you submit.
- PINs and passwords reach ykman on stdin, one line per ykman prompt, never on
  its command line. The public default management key is the one exception
  that is passed as an argument (only by "Protect PIV management key"; the PIV
  key and certificate actions answer ykman's prompt with a blank line, which
  ykman takes as the default key).
- Files passed between ykman steps (the public key of a new PIV key) go in a
  private temporary folder that is removed afterward.
- After every change (or failed attempt) the app re-reads the key, so retry
  counters and warnings are current. Changing the FIDO2 PIN or the OATH password
  also re-reads the key just before the change, in case it was changed elsewhere.
- Quitting while a change is being written asks first: stopping ykman midway
  can leave a change half done.
- OATH names cannot hold line breaks or control characters, or start with
  digits and "/" (the key would read that as the time period).
- A timeout while generating a large PIV RSA key (keydash waits up to 10
  minutes for RSA 3072 and 4096) is reported with a note that the slot may have
  changed anyway; check it after the reload.
- "Reset PIV PIN with PUK" warns when the management key is derived from the
  PIN (an old PIV Manager setup): ykman sets the new PIN but does not derive the
  management key again, so slots cannot be changed afterward until a PIV reset.

### OATH names that clash

keydash reads accounts from ykman's text output, one account per line. Other
tools (including `ykman oath accounts uri`) accept names with line breaks, and a
crafted name such as `Evil:x, TOTP, 30` followed by a line break and
`GitHub:alice@example.com` prints exactly like two accounts. keydash cannot tell
that apart from real accounts. When such a name collides with a real account,
the same name shows up twice: keydash then marks both rows "name clash", shows
no code for them, and will not rename or delete them, because ykman would act
on whichever account it matches first. Remove the unknown account with Yubico
Authenticator, which lists accounts without going through text. Without a
collision, a crafted name only shows its own codes under a misleading name.

## Is it genuine?

On Overview, the "Check authenticity" button (also in the `a` list) asks the
key to prove it holds an attestation key that Yubico put there at the factory,
the check Yubico's own verify page (yubico.com/genuine) makes:

- FIDO2, the first choice: the key makes a throwaway credential (it is not
  discoverable, so nothing is saved on the key) and signs it with its
  attestation key. Touch the key when it blinks. A key with a FIDO2 PIN may ask
  for it first. ykman has no command for this, so it is the one place keydash
  talks to a key without ykman, through Yubico's `fido2` library. It needs only
  that key plugged in, since FIDO2 cannot tell keys apart.
- PIV, the fallback (FIDO2 turned off, or other keys plugged in): `ykman piv
  keys attest` on a slot whose key was made on the key, signed by the key's
  attestation certificate in slot F9. A key imported into a slot cannot be
  attested, and a new key has no PIV keys at all. PIV attestation takes no
  challenge, so on its own it cannot rule out certificates copied from another
  key. keydash therefore asks for the PIV PIN and has the attested key sign a
  certificate request naming a random challenge (`ykman piv certificates
  request`, which writes the request to a temporary file and changes nothing on
  the key), then checks that signature against the attested public key. A wrong
  PIN uses up one of its retries, and keydash stops after one wrong PIN. A key
  with a touch policy blinks for a touch. Skip the PIN and keydash says only
  "Yubico certificates check out", not "Genuine YubiKey".

The signature must chain to one of Yubico's root certificates, with every
certificate on the way valid today, a certificate authority, and within its
path length, and through Yubico's CAs for that kind of attestation (FIDO or U2F
for FIDO2, PIV for PIV). Certificates the key sends beyond its own attestation
certificate are ignored. The FIDO2 device must also report the same firmware as
the selected key.

The roots and intermediates are Yubico's own files from
developers.yubico.com/PKI, shipped unmodified in `pki/` with Yubico's OpenPGP
signature of the roots file and Yubico's public signing key (`pki/SOURCE.txt`
says where they came from). `keydash -u` downloads newer copies to
`$XDG_DATA_HOME/keydash/pki/` (`KEYDASH_PKI_URL` picks another address) and adds
them to the shipped ones, so a new root arrives with an update.

### How the certificates are protected

A root certificate decides which keys pass, so keydash trusts a roots file only
when Yubico's OpenPGP signature of it checks out:

- `gpgv` checks the signature, with an empty GnuPG home so no keyring of yours is
  read.
- Only a signature by Yubico's key `57A9 DEED 4C6D 962A 923B B691 816F 3ED9 9921
  835E` counts (the key Yubico lists at
  developers.yubico.com/Software_Projects/Software_Signing.html). The
  fingerprint is pinned in `ykgenuine.py`; gpgv works it out from the key
  itself, so a key file cannot claim it.
- The check runs every time the files are read, for the shipped copy and the
  one `-u` saved, so a file changed on disk later is left out (`--check` says
  so). The saved roots file is kept byte for byte, with its signature.
- `-u` saves nothing unless the downloaded roots match the signature. It also
  refreshes Yubico's key from keys.openpgp.org (`KEYDASH_SIGNING_KEY_URL`), for
  new signing subkeys or a revocation; that copy is used only for the pinned
  fingerprint.
- Every saved copy of the key is checked, and a revocation in any of them wins.
  A revoked key that `-u` downloads is saved and stops the update, so later
  checks refuse what it signed too.
- A signature from a key that has since expired counts only if it was made
  before the key expired (read from the key with `gpg --show-keys`).
- Yubico does not sign the intermediates file. Each intermediate is accepted
  only with a path of signatures up to a signed root, and an attestation must
  still chain all the way to one.

Without `gpgv`, no copy of the roots is trusted and the check cannot run.

A failed check can mean a counterfeit key, or a Yubico certificate newer than
keydash has: run `keydash -u` and check again.

## Firmware advisory data

`advisories.json` lists Yubico's firmware advisories with the affected version
ranges as published, the date they were last reviewed, and the source. It also
lists the other advisories on Yubico's index (desktop software, libraries, the
YubiHSM SDK) with the reason each one does not apply to key firmware, and the
link to each page (`not_firmware_urls`; `-u` fills in missing links from Yubico's
index). `keydash --list-advisories` prints all of it.

Yubico publishes advisories as web pages, not as structured data.
`keydash -u` keeps the data current in four steps:

1. It downloads the curated `advisories.json` from this repo (`ADVISORIES_URL`
   near the top of `keydash`; `--advisories-url` or the `KEYDASH_ADVISORIES_URL`
   environment variable picks another, and an empty `KEYDASH_ADVISORIES_URL`
   skips the download). The download
   must be valid advisory data and not older than the data in use. With no URL, or
   when the download fails, it says so and carries on with step 2.
2. It reads Yubico's advisory index (`KEYDASH_ADVISORY_INDEX_URL` picks another
   address) and opens the page of each advisory the data does not cover yet, up
   to 25 per run (later runs pick up the rest; a rebuild reads them all):
   - a firmware advisory whose affected versions can be read is added, marked
     "read from yubico.com automatically" wherever it is shown;
   - a software advisory is recorded as not about key firmware, with the reason;
   - anything it cannot read confidently is listed as needing a manual look,
     with its link, and is tried again on the next run. It never guesses.
3. For every advisory with a CVE whose scores are missing or more than 30 days
   old, it reads the CVSS base scores from NIST's National Vulnerability
   Database (the CVE API at nvd.nist.gov; `KEYDASH_NVD_URL` picks another
   address), pausing between requests to stay within NVD's limits. A failed
   lookup keeps the scores it had.

   If Yubico's index cannot be read, steps 2 and 3 are skipped; step 4 still
   runs.
4. It downloads Yubico's attestation certificates and their OpenPGP signature
   (see "Is it genuine?" above) and saves them when they changed. A download
   whose roots do not match Yubico's signature, that holds no valid root
   certificates, or whose intermediates do not chain to them, is refused and the
   certificates in use are kept.

It ends with a summary and the start and end times and how long it took.

### CVSS scores

CVSS scores come only from NVD's record of each CVE, the same numbers
nvd.nist.gov shows. Each is kept with its CVSS version, base score, severity,
vector, and who NVD lists as the scorer: `NIST` itself, or, while NIST has not
analyzed the CVE, the CVE's assigner (such as `MITRE`) or `CISA-ADP`. When one
CVE has scores in several CVSS versions (CVE-2017-15361 has CVSS 3.0: 5.9 MEDIUM
and CVSS 2.0: 4.3 MEDIUM), all of them are kept and shown, never averaged or
merged: NIST's newest version leads, then the newest from other scorers.
Yubico's own rating word stays the label; when Yubico gives none, the leading
CVSS severity decides how prominently the advisory is shown. The number printed
on Yubico's page is not used as a score: its CVSS version is only in a link, and
it can include temporal metrics. Advisories without a CVE have no CVSS score.

If the data in use does not load at all (a damaged shipped file and no usable
local copy), step 1 replaces it with the download. With no URL, or when the
download fails, `-u` rebuilds the data from Yubico's index alone: every advisory
it can read is added as read automatically, software advisories are recorded,
and the rest are listed as needing a manual look. Older pages use layouts the
reader does not know, so a rebuilt file covers fewer advisories than the curated
one; it is saved with a `reviewed` date of 2000-01-01 so that any curated file
(a reinstall or a later download) takes over again. If yubico.com cannot be read
either, nothing is saved, and the dashboard and `--check` still work without
advisory data.

The result goes to `$XDG_DATA_HOME/keydash/advisories.json` (created from the
shipped file the first time, updated after that), along with the date of the
check. The shipped file is not modified, so a git checkout stays clean. The
dashboard and `--check` use the local copy while it is at least as new as the
shipped file, and warn when the data has not been reviewed or checked for 180
days.

The page reader was tested against Yubico's real pages: for the five firmware
advisories in the current page layout (2019 to 2025) it gives the same answer as
the hand-curated data for every model and version tried, and it classifies
every software advisory correctly. Older pages use other layouts, which is why
those entries stay hand-curated.

ykman names a CSPN-certified key like any YubiKey 5 ("CSPN" is not in its name),
so rules for the `yk5_cspn` family also match YubiKey 5 keys: a CSPN advisory
may then warn about a key it does not apply to, but it never stays silent for a
CSPN key.

To add or correct an advisory, edit `advisories.json` and bump `reviewed`.
`tests/test_actions_advisories.py` has a table of model and firmware cases that
should keep passing.

## Requirements

- `ykman` (yubikey-manager 5.2.1 or later). It is the only way keydash talks to
  a key. See "ykman versions" below.
- `uv`. Every keydash command runs in the project's Python 3.15 environment,
  which uv builds with Textual from `pyproject.toml` the first time keydash runs.
- `pcscd`, for OATH, PIV, OpenPGP and HSM Auth:
  `sudo systemctl enable --now pcscd.socket`
- Optional: `wl-copy` (Wayland) or `xclip`/`xsel` (X11) for copying codes. Without
  them, copying uses OSC 52, which works in many terminals.
- `gpgv` (GnuPG), which checks Yubico's signature of its root certificates for
  the genuineness check. Debian and Ubuntu install it with apt.
- For the genuineness check over FIDO2: read and write access to the key's
  `/dev/hidraw*` device, which the same udev rules that let `ykman fido` work
  give (package `libu2f-udev`). `fido2` and `cryptography` come from
  `pyproject.toml`.

### ykman versions

keydash reads the output of every ykman release from 5.2.1 (Ubuntu 24.04's own
package) through 5.9.2 (the current release, from PyPI or Homebrew; Yubico's PPA
has 5.5.1 for 24.04). Older releases print some information differently and lack
some commands, so a few things depend on the version. `keydash --check` lists
the ones that apply to the ykman it finds.

- Before 5.3: PIV slots that hold a key but no certificate are not shown, so
  generating a key into a slot without a certificate always asks you to type the
  slot first (it may hold a key). Deleting a PIV key and the RSA3072, RSA4096,
  Ed25519 and X25519 key types are not offered.
- Before 5.5: ykman reads old command names anywhere on its command line, so
  keydash refuses OATH names such as `mode` or `oath list`. Protecting the PIV
  management key keeps its algorithm on every version (keydash passes it).
- 5.6 and later: `openpgp info` shows touch policies only for stored keys, not
  for empty slots or the attestation key, so keydash offers those keys only.
- 5.6 and later on a YubiKey 5 FIPS: protecting the PIV management key needs
  the key in FIPS approved mode first.

To install the current release: `uv tool install yubikey-manager` (or
`brew install ykman`), then check that `which ykman` finds it first, or point
keydash at it with `--ykman`.

A Homebrew ykman brings its own pcsc-lite, which looks for pcscd's socket under
Homebrew's folder and so finds none ("PC/SC not available" when you run it
yourself). keydash runs ykman with `PCSCLITE_CSOCK_NAME` set to the system socket
in `/run/pcscd` unless you set that variable yourself; to use that ykman outside
keydash too, add `export PCSCLITE_CSOCK_NAME=/run/pcscd/pcscd.comm` to your shell
profile.

## Install

Clone the repo anywhere and put the launcher on your `PATH`, for example:

```
git clone https://github.com/tlzkite/keydash.git ~/src/keydash
ln -s ~/src/keydash/keydash ~/.local/bin/keydash
```

The launcher finds its folder through the symlink, and `uv` sets up the
environment inside the clone the first time it runs.

## Usage

```
keydash -u             # refresh advisory data and Yubico's certificates
keydash --check        # dependencies, then each connected key and its advisories
keydash --list-advisories  # every advisory in the data in use, for any key
keydash                # open the dashboard
keydash -d 12345678    # start on the key with this serial
keydash --theme nord   # a theme for this run (one picked with ctrl+p is saved)
```

`keydash --help` lists every option. Inside the dashboard press `?` for keys.
The main ones: `1`-`7` switch tabs, `a` opens actions, `n` adds an OATH account,
`delete` deletes the selected one, `/` filters OATH accounts,
`enter` or `c` copies a code, `u` unlocks OATH, `p` lists passkeys, `l` shows the
ykman commands run so far, `ctrl+p` opens the command palette (themes), `q` quits.

If PIV or OpenPGP show "Failed to connect" while gpg is using the key, gpg's
`scdaemon` is probably holding it: `gpgconf --kill scdaemon` releases it (gpg
starts it again when needed).

## How it works

- `keydash` is the launcher. Its shebang only finds a `python3` to start from:
  before doing anything else, every command re-runs itself with
  `uv run --project <this folder>`, so `--help`, `--check`, `-u` and the
  dashboard all run on the environment's Python 3.15 with Textual. (A public
  script cannot name the clone's folder in its shebang; the launcher finds it
  through any symlink.)
- `ykcore.py` runs `ykman` and parses its output. Calls are serialized, because
  the smart card interface does not like parallel access.
- `ykgenuine.py` checks attestations against Yubico's certificates; it is the
  only code that talks to a key without `ykman` (FIDO2, through `fido2`).
- `yktui.py` is the Textual app: layout, styles, device discovery and loading.
  Each tab's code lives in its own module, mixed into the app: `ykoverview.py`,
  `ykoath.py`, `ykfido.py`, `ykpiv.py` and `ykothers.py` (OpenPGP, OTP, HSM
  Auth). `ykui.py` holds what they share (tab names, settings, markup helpers,
  per-key state). `ykactions.py` has the write actions and `ykdialogs.py` all
  dialogs.
- The tab classes subclass `textual.App` (through `ykui.TabBase`) because Textual
  only registers `@on(...)` handlers on its own class hierarchy; a plain mixin
  would silently drop them.
- PINs and passwords go to `ykman` on stdin, never on its command line, so they
  do not appear in the process list. The OATH password is kept in memory while
  that key is selected, so codes can refresh. The FIDO2 PIN is used once and
  dropped.
- Settings (only the theme) live in `$XDG_CONFIG_HOME/keydash/settings.json`.
- `$XDG_STATE_HOME/keydash/touch.json` remembers which OATH accounts need a
  touch, so a key whose only account needs one blinks for it once, not on every
  start (ykman calculates a lone account by itself). It holds SHA-256 hashes of
  the key's serial and the account name, never the names.

## Development

```
uv sync                    # create .venv (textual, rich, fido2, cryptography, pytest, ruff)
uv run pytest -q tests     # all tests, about 10 minutes, no key needed
uv run ruff check .
```

The tests need `gpg` and `gpgv` (GnuPG): they make throwaway OpenPGP keys to
sign test certificate files.

GitHub Actions (`.github/workflows/tests.yml`) runs ruff and the whole suite on
every push and pull request, once for each ykman layout (5.2.1, 5.5.1, 5.9.2).

- `tests/test_ykcore.py` checks the parsers against sample output in ykman
  5.5.1's exact format, so a ykman update that changes its output shows up as a
  test failure, not a confusing screen.
- `tests/test_ykman_versions.py` checks the layouts that differ between ykman
  releases. `tests/fake_ykman.py` imitates 5.5.1 by default; `FAKE_YK_VERSION=5.2.1`
  or `FAKE_YK_VERSION=5.9.2` runs the whole suite against the other layouts.
- `tests/test_actions_advisories.py` checks the stdin order for every write
  action, PIN rules, and advisory matching across models and firmware versions.
- `tests/test_tui.py` and `tests/test_writes.py` drive the dashboard headlessly
  against `tests/fake_ykman.py`, which keeps each fake key's PINs in a state
  file so a change shows up on the next read. Scenarios: a full key, a fresh
  key with defaults, a locked OATH key, two and three keys, no key, and no
  pcscd. The tests stub `wl-copy`, use a temporary settings folder, and check
  that no PIN or password ever reaches ykman's command line.
- `tests/test_genuine.py` checks the authenticity check against a made-up
  certificate hierarchy shaped like Yubico's: FIDO2 attestation, the PIV
  attestation and its signed challenge, and counterfeits that must fail.
- `tests/test_pki_signature.py` checks the OpenPGP signature rules for Yubico's
  certificates: tampered or unsigned files, other keys, revoked and expired keys,
  and what `-u` saves or refuses. It also checks that the shipped files carry
  Yubico's real signature.

## License

GPL-3.0-or-later
