"""SCRAM style SASL bind exchanges over LDAP.

Wire contract (migration note):

* Client first is ``n,,n=<escaped-user>,r=<nonce>``: three top-level pieces —
  the fixed letter ``n``, an empty piece and the two key/value pairs.  Commas
  and equals signs inside the user name are escaped as ``=2C`` and ``=3D``;
  a literal unescaped comma or an unknown escape is a format error.  The
  client random string is 8..64 characters with no comma or equals sign.
* Server first is ``r=<combined>,s=<salt>,i=<count>``: the combined string must
  start with the client random string and be strictly longer; the salt is
  unpadded standard base64 text decoding to 12..64 bytes; the iteration count
  is 4096..100000 and both boundary values are legal.
* Client final is ``c=biws,r=<combined>,p=<proof>``: the channel binding is the
  exactly four literal characters ``biws`` (a prefix match does not count);
  the random-string echo must equal the combined string verbatim; the proof is
  the first 32 lowercase hex characters of SHA-256 over the secret, one bar and
  the complete authentication message, compared case sensitively (one wrong
  character fails).
* The whole chain advances through parse, mechanism, challenge, response and
  settle.  A refusal stops the stage trail at the stage that refused and never
  hands out a session key.  Repeating the same input gives the same conclusion;
  a missing final packet is refused at the response stage.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac  # noqa: F401  (kept for the module's original import surface)

ERROR = "invalid sasl exchange"
STAGES = ("parse", "mechanism", "challenge", "response", "settle")
MECHANISMS = {
    "SCRAM-SHA-256": {"min_iterations": 4096, "max_iterations": 100000, "proof_len": 32},
    "SCRAM-SHA-1": {"min_iterations": 4096, "max_iterations": 100000, "proof_len": 32},
}
DEFAULT_MECHANISM = "SCRAM-SHA-256"
PROOF_LEN = 32
HEX = "0123456789abcdef"
CHANNEL_BINDING = "biws"
MIN_NONCE = 8
MAX_NONCE = 64
USER_MAX = 64
MESSAGE_MAX = 256
SALT_TEXT_MAX = 128
SALT_BYTES = (12, 64)
B64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
B64_ALPHABET = set(B64_CHARS)


def _mechanism(mech):
    entry = MECHANISMS.get(mech) if isinstance(mech, str) else None
    if entry is None:
        raise ValueError(ERROR)
    return entry


def _text(value, limit, banned=""):
    """Validate an ASCII text value: non-empty, at most ``limit`` chars."""
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    if any(char in text for char in banned):
        raise ValueError(ERROR)
    return text


def _b64(raw):
    return base64.b64encode(raw).decode("ascii").rstrip("=")


def _unb64(text):
    """Decode unpadded *standard* base64.

    Padding characters, the URL-safe alphabet and any character outside the
    standard alphabet are rejected instead of being tolerated.
    """
    if not isinstance(text, str) or not text or "=" in text:
        raise ValueError(ERROR)
    if any(char not in B64_ALPHABET for char in text):
        raise ValueError(ERROR)
    if len(text) % 4 == 1:
        raise ValueError(ERROR)
    padded = text + "=" * (-len(text) % 4)
    try:
        return base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(ERROR) from exc


def _escape(name):
    """Escape the user name: ``=`` -> ``=3D``, ``,`` -> ``=2C``."""
    out = []
    for char in name:
        if char == "=":
            out.append("=3D")
        elif char == ",":
            out.append("=2C")
        else:
            out.append(char)
    return "".join(out)


def _unescape(name):
    out = []
    index = 0
    while index < len(name):
        char = name[index]
        if char == "=":
            token = name[index + 1 : index + 3]
            if token == "2C":
                out.append(",")
            elif token == "3D":
                out.append("=")
            else:
                raise ValueError(ERROR)
            index += 3
            continue
        if char == ",":
            raise ValueError(ERROR)
        out.append(char)
        index += 1
    text = "".join(out)
    if not text:
        raise ValueError(ERROR)
    return text


def _proof(secret, auth_message):
    raw = bytes(secret) + b"|" + auth_message.encode("ascii")
    return hashlib.sha256(raw).hexdigest()[:PROOF_LEN]


def _reject(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    result["user"] = ""
    result["key"] = ""
    return result


def mechanism_profile(mech=DEFAULT_MECHANISM):
    """Report the parameters a mechanism insists on."""
    entry = _mechanism(mech)
    return {
        "mech": mech,
        "min_iterations": entry["min_iterations"],
        "max_iterations": entry["max_iterations"],
        "proof_len": entry["proof_len"],
        "channel_binding": CHANNEL_BINDING,
    }


def client_first(user, nonce):
    """Write the first client message ``n,,n=<user>,r=<nonce>``."""
    name = _text(user, USER_MAX)
    text = _text(nonce, MAX_NONCE, ",=")
    if len(text) < MIN_NONCE:
        raise ValueError(ERROR)
    return "n,,n=%s,r=%s" % (_escape(name), text)


def parse_client_first(text):
    """Read the first client message back, enforcing the wire grammar."""
    value = _text(text, MESSAGE_MAX)
    parts = value.split(",")
    # Exactly: fixed mechanism flag "n", empty GS2 authorization id,
    # then the ``n=<user>`` and ``r=<nonce>`` key/value pieces.
    if len(parts) != 4 or parts[0] != "n" or parts[1] != "":
        raise ValueError(ERROR)
    name_field, nonce_field = parts[2], parts[3]
    if not name_field.startswith("n=") or not nonce_field.startswith("r="):
        raise ValueError(ERROR)
    name = _unescape(name_field[2:])
    nonce = _text(nonce_field[2:], MAX_NONCE, ",=")
    if len(nonce) < MIN_NONCE:
        raise ValueError(ERROR)
    return {"user": name, "nonce": nonce, "text": value}


def server_first(client_first_text, salt_text, server_nonce, iterations):
    """Answer with the combined nonce, the salt and the iteration count."""
    first = parse_client_first(client_first_text)
    server_part = _text(server_nonce, MAX_NONCE, ",=")
    combined = first["nonce"] + server_part
    if not combined.startswith(first["nonce"]) or len(combined) <= len(first["nonce"]):
        raise ValueError(ERROR)
    salt = _unb64(_text(salt_text, SALT_TEXT_MAX))
    if not SALT_BYTES[0] <= len(salt) <= SALT_BYTES[1]:
        raise ValueError(ERROR)
    entry = _mechanism(DEFAULT_MECHANISM)
    try:
        count = int(iterations)
    except (TypeError, ValueError) as exc:
        raise ValueError(ERROR) from exc
    if not entry["min_iterations"] <= count <= entry["max_iterations"]:
        raise ValueError(ERROR)
    salt_value = _b64(salt)
    text = "r=%s,s=%s,i=%d" % (combined, salt_value, count)
    return {
        "text": text,
        "state": {
            "user": first["user"],
            "client_first": first["text"],
            "client_nonce": first["nonce"],
            "combined": combined,
            "salt": salt_value,
            "iterations": count,
            "server_first": text,
        },
    }


def _auth(state, head):
    return state["client_first"] + "," + state["server_first"] + "," + head


def auth_message(state, final_text):
    """Write the authentication message the proof covers."""
    body = _text(final_text, MESSAGE_MAX)
    head, sep, proof = body.rpartition(",p=")
    if not sep or not head or not proof:
        raise ValueError(ERROR)
    return _auth(state, head)


def client_final(state, secret):
    """Write the final client message with its proof."""
    head = "c=%s,r=%s" % (CHANNEL_BINDING, state["combined"])
    return "%s,p=%s" % (head, _proof(secret, _auth(state, head)))


def _rejected_final(reason):
    return {"state": "rejected", "reason": reason, "key": ""}


def verify(state, final_text):
    """Check the final client message against the challenge.

    Checks run in protocol order: shape, channel binding (verbatim four
    characters), nonce echo (verbatim combined string) and proof (exact,
    case-sensitive).  Any malformed input yields a rejected verdict rather
    than raising.
    """
    try:
        body = _text(final_text, MESSAGE_MAX)
    except (TypeError, ValueError):
        return _rejected_final("malformed_client_final")
    fields = body.split(",")
    if len(fields) != 3:
        return _rejected_final("malformed_client_final")
    binding_field, nonce_field, proof_field = fields
    if (
        not binding_field.startswith("c=")
        or not nonce_field.startswith("r=")
        or not proof_field.startswith("p=")
    ):
        return _rejected_final("malformed_client_final")
    binding = binding_field[2:]
    echo = nonce_field[2:]
    supplied_proof = proof_field[2:]
    if binding != CHANNEL_BINDING:
        return _rejected_final("channel_binding_mismatch")
    if echo != state.get("combined"):
        return _rejected_final("nonce_mismatch")
    head = binding_field + "," + nonce_field
    try:
        expected = _proof(state["secret"], _auth(state, head))
    except (TypeError, ValueError):
        return _rejected_final("malformed_client_final")
    if supplied_proof != expected:
        return _rejected_final("proof_mismatch")
    return {
        "state": "ok",
        "reason": "",
        "key": hashlib.sha256(
            (state["salt"] + supplied_proof).encode("ascii")
        ).hexdigest()[:PROOF_LEN],
    }


def run_bind(client_first_text, salt_text, server_nonce, iterations, secret, final_text):
    """Walk parse, mechanism, challenge, response and settle."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "user": "",
        "key": "",
    }
    try:
        first = parse_client_first(client_first_text)
    except (TypeError, ValueError):
        return _reject(result, "parse", "malformed_client_first")
    if not first["user"] or len(first["nonce"]) < MIN_NONCE:
        return _reject(result, "mechanism", "weak_parameters")
    try:
        challenge = server_first(client_first_text, salt_text, server_nonce, iterations)
    except (TypeError, ValueError):
        return _reject(result, "challenge", "weak_parameters")
    state = dict(challenge["state"], secret=secret)
    verdict = verify(state, final_text)
    if verdict["state"] != "ok":
        return _reject(result, "response", verdict["reason"])
    result["state"] = "accepted"
    result["stage"] = "settle"
    result["reason"] = ""
    result["stages"] = list(STAGES)
    result["user"] = state["user"]
    result["key"] = verdict["key"]
    return result
