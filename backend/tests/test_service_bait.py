"""Service accounts with default passwords: the bot gets in and finds the service's config."""

from beeflag.sensors.fake_shell import FakeShell
from beeflag.sensors.ssh_server import LoginPolicy


def test_service_accounts_seen_in_the_wild_get_in():
    policy = LoginPolicy("weak")
    for user, password in [("kafka", "kafka"), ("erp", "erp@123"), ("ftp", "ftp"),
                           ("msc", "msc"), ("mapr", "mapr"), ("jenkins", "jenkins123")]:
        assert policy.allows(user, password), (user, password)
    assert not policy.allows("kafka", "a-real-password")


def test_kafka_home_has_its_config():
    shell = FakeShell("node-01", "kafka")
    assert "kafka" in shell.run("ls ~")[0]
    jaas = shell.run("cat ~/kafka/config/kafka_server_jaas.conf")[0]
    assert "PlainLoginModule" in jaas
    assert shell.run("id")[0].startswith("uid=")
