"""Bots hunting blockchain nodes get in and find the key files they came for."""

import json

from beeflag.sensors.fake_shell import FakeShell
from beeflag.sensors.ssh_server import LoginPolicy


def run(shell: FakeShell, line: str) -> str:
    return shell.run(line)[0]


def test_crypto_node_users_get_in_with_default_passwords():
    policy = LoginPolicy("weak")
    assert policy.allows("firedancer", "firedancer")
    assert policy.allows("blockscout", "blockscout")
    assert not policy.allows("blockscout", "s3cure-and-long")


def test_solana_validator_keys():
    shell = FakeShell("node-01", "firedancer")
    key = json.loads(run(shell, "cat ~/validator-keypair.json"))
    assert len(key) == 64 and all(0 <= b < 256 for b in key)
    assert "validator-keypair.json" in run(shell, "ls ~")
    assert "firedancer:x:1002" in run(shell, "grep firedancer /etc/passwd")
    assert run(shell, "id").startswith("uid=1002(firedancer)")


def test_evm_keystore_and_env():
    shell = FakeShell("node-01", "blockscout")
    found = run(shell, "find ~ -name 'UTC--*'").strip()
    keystore = json.loads(run(shell, f"cat {found}"))
    assert keystore["version"] == 3 and len(keystore["address"]) == 40
    assert "DATABASE_URL=" in run(shell, "cat ~/blockscout/.env")


def test_ordinary_users_get_no_wallets():
    shell = FakeShell("node-01", "root")
    assert run(shell, "ls ~/.ethereum ~/validator-keypair.json 2>/dev/null") == ""


def test_reading_keys_is_tagged():
    from beeflag.classify import classify_command

    assert "wallet-theft" in classify_command("cat ~/validator-keypair.json")
    assert "wallet-theft" in classify_command("tar czf /tmp/k.tgz ~/.ethereum/keystore")
    assert "wallet-theft" not in classify_command("ls -la")


def test_crossed_node_credentials_from_the_wild():
    policy = LoginPolicy("weak")
    for user, password in [("solana", "firedancer"), ("ubuntu", "shredstream"),
                           ("shredstream", "shredstream"), ("eigen", "eigen")]:
        assert policy.allows(user, password), (user, password)
    assert not policy.allows("zq9xk", "zq9xk")
