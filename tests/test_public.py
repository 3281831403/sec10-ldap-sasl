"""Public smoke tests for the SCRAM style SASL bind."""

from __future__ import annotations

import base64

import pytest

from saslbind import (
    STAGES,
    auth_message,
    client_final,
    client_first,
    mechanism_profile,
    run_bind,
    server_first,
    verify,
)

SECRET = b"correct horse battery staple"
SALT = base64.b64encode(b"0123456789abcdef").decode("ascii").rstrip("=")


def first():
    return client_first("ann", "abcdefgh1234")


def challenge():
    return server_first(first(), SALT, "srvnonce987", 4096)


def test_profile_reports_mechanism_parameters() -> None:
    modern = mechanism_profile()
    assert (modern["mech"], modern["min_iterations"], modern["max_iterations"]) == (
        "SCRAM-SHA-256",
        4096,
        100000,
    )
    assert modern["proof_len"] == 32
    assert modern["channel_binding"] == "biws"
    with pytest.raises(ValueError):
        mechanism_profile("PLAIN")


def test_client_first_escapes_the_name_and_checks_the_nonce() -> None:
    assert client_first("ann", "abcdefgh1234") == "n,,n=ann,r=abcdefgh1234"
    assert client_first("a,b", "abcdefgh1234").startswith("n,,n=a=2Cb,")
    assert client_first("a=b", "abcdefgh1234").startswith("n,,n=a=3Db,")
    with pytest.raises(ValueError):
        client_first("ann", "short")
    with pytest.raises(ValueError):
        client_first("ann", "abcdefgh1234,")
    with pytest.raises(ValueError):
        client_first("", "abcdefgh1234")


def test_challenge_binds_the_nonce_and_the_parameters() -> None:
    made = challenge()
    assert made["text"].startswith("r=abcdefgh1234srvnonce987,s=")
    assert made["state"]["combined"] == "abcdefgh1234srvnonce987"
    with pytest.raises(ValueError):
        server_first(first(), SALT, "srvnonce987", 4095)
    with pytest.raises(ValueError):
        server_first(first(), SALT, "srvnonce987", 100001)
    with pytest.raises(ValueError):
        server_first(first(), SALT + "==", "srvnonce987", 4096)
    with pytest.raises(ValueError):
        server_first(first(), base64.b64encode(b"short").decode("ascii").rstrip("="), "srv", 4096)


def test_final_message_carries_the_proof_and_the_echo() -> None:
    made = challenge()
    state = dict(made["state"], secret=SECRET)
    final = client_final(made["state"], SECRET)
    assert final.startswith("c=biws,r=abcdefgh1234srvnonce987,p=")
    ok = verify(state, final)
    assert ok["state"] == "ok"
    assert len(ok["key"]) == 32
    wrong = verify(dict(state, secret=b"other secret"), final)
    assert wrong["state"] == "rejected"
    assert wrong["reason"] == "proof_mismatch"
    broken = final[:-1] + ("0" if final[-1] != "0" else "1")
    assert verify(state, broken)["reason"] == "proof_mismatch"
    assert verify(state, final.replace("c=biws", "c=biwsx"))["reason"] == "channel_binding_mismatch"
    assert auth_message(state, final).endswith("c=biws,r=abcdefgh1234srvnonce987")


def test_bind_walks_every_stage_and_needs_a_final_message() -> None:
    made = challenge()
    final = client_final(made["state"], SECRET)
    done = run_bind(first(), SALT, "srvnonce987", 4096, SECRET, final)
    assert done["state"] == "accepted"
    assert done["stage"] == "settle"
    assert done["stages"] == list(STAGES)
    assert done["user"] == "ann"
    assert len(done["key"]) == 32
    empty = run_bind(first(), SALT, "srvnonce987", 4096, SECRET, "")
    assert empty["state"] == "rejected"
    assert empty["stage"] == "response"
    assert empty["stages"] == ["parse", "mechanism", "challenge", "response"]
    assert empty["key"] == ""
    bad = run_bind("n,,n=ann", SALT, "srvnonce987", 4096, SECRET, final)
    assert bad["stage"] == "parse"
    assert bad["stages"] == ["parse"]