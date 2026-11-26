"""SSH password authentication using Paramiko."""

from pathlib import Path

import paramiko

from cred_spray.core.errors import UnsupportedCredentialError
from cred_spray.core.models import Credential, Target
from cred_spray.modules.base import ServiceModule


class SSHModule(ServiceModule):
    name = "ssh"
    default_port = 22
    alternate_ports = [2222]

    @staticmethod
    def _client(known_hosts: str | None) -> paramiko.SSHClient:
        client = paramiko.SSHClient()
        if known_hosts:
            path = Path(known_hosts).expanduser()
            if not path.is_file():
                raise FileNotFoundError(f"SSH known-hosts file not found: {known_hosts}")
            client.load_host_keys(str(path))
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
        else:
            # Do not persist keys silently. The CLI documents that this mode
            # validates credentials but not server identity.
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        return client

    def test_credential(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> bool:
        if credential.is_hash:
            raise UnsupportedCredentialError("SSH password authentication does not support NT hashes")
        client = self._client(kwargs.get("ssh_known_hosts"))
        try:
            client.connect(
                hostname=target.host,
                port=target.port or self.default_port,
                username=credential.username,
                password=credential.password,
                timeout=timeout,
                allow_agent=False,
                look_for_keys=False,
                banner_timeout=timeout,
                auth_timeout=timeout,
            )
            return True
        except paramiko.AuthenticationException:
            return False
        finally:
            client.close()

    def verify_access(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> str | None:
        client = self._client(kwargs.get("ssh_known_hosts"))
        try:
            client.connect(
                hostname=target.host,
                port=target.port or self.default_port,
                username=credential.username,
                password=credential.password,
                timeout=timeout,
                allow_agent=False,
                look_for_keys=False,
                banner_timeout=timeout,
                auth_timeout=timeout,
            )
            _stdin, stdout, _stderr = client.exec_command("id 2>/dev/null || whoami", timeout=timeout)
            return stdout.read().decode("utf-8", errors="replace").strip()
        finally:
            client.close()
