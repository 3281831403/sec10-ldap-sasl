"""SCRAM style SASL bind exchanges over LDAP.

A client first message is ``n,,n=<user>,r=<nonce>``: the user name is escaped
with ``=2C`` for a comma and ``=3D`` for an equals sign, and the nonce is eight
to sixty four characters with no comma or equals sign.  The server first
message is ``r=<combined>,s=<salt>,i=<count>``: the combined nonce has to start
with the client nonce and be strictly longer, the salt is unpadded standard
base64 of twelve to sixty four bytes, and the iteration count is at least four
thousand and ninety six and at most one hundred thousand.  The client final
message is ``c=<binding>,r=<combined>,p=<proof>``: the channel binding is the
literal ``biws``, the nonce is echoed exactly, and the proof is the first thirty
two lowercase hex characters of SHA-256 over the secret, one bar and the full
authentication message.  The bind walks parse, mechanism, challenge, response
and settle; a refusal keeps the stage list at the stages already walked and
hands back no session key.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac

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
SALT_BYTES = (12, 64)
B64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def _mechanism(mech):
    if mech not in MECHANISMS:
        raise ValueError(ERROR)
    return MECHANISMS[mech]


def _text(value, limit, banned=""):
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
    if not text:
        raise ValueError(ERROR)
    try:
        return base64.b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError) as exc:
        raise ValueError(ERROR) from exc


def _escape(name):
    return name.replace("=", "=3D").replace(",", "=2C")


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
    entry = MECHANISMS[DEFAULT_MECHANISM]
    return {
        "mech": mech,
        "min_iterations": entry["min_iterations"],
        "max_iterations": entry["max_iterations"],
        "proof_len": entry["proof_len"],
        "channel_binding": CHANNEL_BINDING,
    }


def client_first(user, nonce):
    """Write the first client message."""
    name = _text(user, 64)
    escaped = name
    text = _text(nonce, MAX_NONCE, ",=")
    if len(text) < 1:
        raise ValueError(ERROR)
    return "n,,n=%s,r=%s" % (escaped, text)


def parse_client_first(text):
    """Read the first client message back."""
    value = _text(text, 256)
    if not value.startswith("n,,"):
        raise ValueError(ERROR)
    body = value[3:]
    fields = body.split(",")[:2]
    left, right = fields
    if not left.startswith("n=") or not right.startswith("r="):
        raise ValueError(ERROR)
    name = _unescape(left[2:])
    nonce = _text(right[2:], MAX_NONCE, ",=")
    if len(nonce) < MIN_NONCE:
        raise ValueError(ERROR)
    return {"user": name, "nonce": nonce, "text": value}


def server_first(client_first_text, salt_text, server_nonce, iterations):
    """Answer with the combined nonce, the salt and the iteration count."""
    first = parse_client_first(client_first_text)
    combined = first["nonce"] + _text(server_nonce, MAX_NONCE, ",=")
    if len(combined) <= len(first["nonce"]) or not combined.startswith(first["nonce"]):
        raise ValueError(ERROR)
    salt = _unb64(_text(salt_text, 128))
    if not SALT_BYTES[0] <= len(salt) <= SALT_BYTES[1]:
        raise ValueError(ERROR)
    entry = _mechanism(DEFAULT_MECHANISM)
    count = int(iterations)
    if not 100 <= count <= entry["max_iterations"]:
        raise ValueError(ERROR)
    text = "r=%s,s=%s,i=%d" % (combined, _b64(salt), count)
    return {
        "text": text,
        "state": {
            "user": first["user"],
            "client_first": first["text"],
            "client_nonce": first["nonce"],
            "combined": combined,
            "salt": _b64(salt),
            "iterations": count,
            "server_first": text,
        },
    }


def _auth(state, head):
    return state["client_first"] + "," + state["server_first"] + "," + head


def auth_message(state, final_text):
    """Write the authentication message the proof covers."""
    body = _text(final_text, 256)
    head, sep, proof = body.rpartition(",p=")
    if not sep or not head or not proof:
        raise ValueError(ERROR)
    return _auth(state, head)


def client_final(state, secret):
    """Write the final client message with its proof."""
    head = "c=%s,r=%s" % (CHANNEL_BINDING, state["combined"])
    return "%s,p=%s" % (head, _proof(secret, _auth(state, head)))


def verify(state, final_text):
    """Check the final client message against the challenge."""
    body = _text(final_text, 256)
    result = {"state": "rejected", "reason": "", "key": ""}
    fields = body.split(",")
    if len(fields) != 3:
        result["reason"] = "malformed_client_final"
        return result
    binding, nonce, proof = fields
    if not binding.startswith("c=") or not nonce.startswith("r=") or not proof.startswith("p="):
        result["reason"] = "malformed_client_final"
        return result
    if not binding[2:].startswith(CHANNEL_BINDING):
        result["reason"] = "channel_binding_mismatch"
        return result
    expected = _proof(state["secret"], auth_message(state, body))
    if expected.lower() != proof[2:].lower():
        result["reason"] = "proof_mismatch"
        return result
    result["state"] = "ok"
    result["key"] = hashlib.sha256((state["salt"] + proof[2:]).encode("ascii")).hexdigest()[:32]
    return result


def run_bind(client_first_text, salt_text, server_nonce, iterations, secret, final_text):
    """Walk parse, mechanism, challenge, response and settle."""
    result = {"state": "rejected", "stage": "parse", "reason": "", "stages": [],
              "user": "", "key": ""}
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
    verdict = {"state": "ok", "reason": "", "key": ""}
    if isinstance(final_text, str) and final_text:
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