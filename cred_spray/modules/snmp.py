"""SNMPv2c community and SNMPv3 authNoPriv validation."""

import asyncio

from pysnmp.hlapi.v3arch import (
    CommunityData,
    ContextData,
    ObjectIdentity,
    ObjectType,
    SnmpEngine,
    UdpTransportTarget,
    UsmUserData,
    get_cmd,
)

from cred_spray.core.errors import UnsupportedCredentialError
from cred_spray.core.models import Credential, Target
from cred_spray.modules.base import ServiceModule

SYS_DESCR = ObjectType(ObjectIdentity("1.3.6.1.2.1.1.1.0"))


class SNMPModule(ServiceModule):
    name = "snmp"
    default_port = 161
    alternate_ports: list[int] = []

    @staticmethod
    def _handle_result(error_indication, error_status, host: str, port: int, snmpv3: bool) -> bool:
        if error_indication:
            error = str(error_indication).lower()
            if "timeout" in error or "no snmp response" in error:
                raise TimeoutError(f"SNMP request to {host}:{port} timed out")
            if snmpv3 and any(marker in error for marker in ("wrong", "unknown", "auth", "securityname")):
                return False
            raise RuntimeError(f"SNMP request failed: {error_indication}")
        # A protocol-level response, including an OID access/status error,
        # proves that the community or USM identity was accepted.
        return True

    async def _query(self, target: Target, credential: Credential, timeout: int, snmpv3: bool):
        engine = SnmpEngine()
        try:
            transport = await UdpTransportTarget.create(
                (target.host, target.port or self.default_port), timeout, 0
            )
            auth = (
                UsmUserData(credential.username, credential.password)
                if snmpv3
                else CommunityData(credential.password)
            )
            return await get_cmd(engine, auth, transport, ContextData(), SYS_DESCR)
        finally:
            engine.close_dispatcher()

    def test_credential(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> bool:
        if credential.is_hash:
            raise UnsupportedCredentialError("SNMP authentication does not support NT hashes")
        snmpv3 = kwargs.get("snmpv3", False)
        error_indication, error_status, _error_index, _var_binds = asyncio.run(
            self._query(target, credential, timeout, snmpv3)
        )
        return self._handle_result(
            error_indication, error_status, target.host, target.port or self.default_port, snmpv3
        )

    def verify_access(self, target: Target, credential: Credential, timeout: int = 5, **kwargs) -> str | None:
        error_indication, error_status, _error_index, var_binds = asyncio.run(
            self._query(target, credential, timeout, kwargs.get("snmpv3", False))
        )
        if not error_indication and not error_status and var_binds:
            return str(var_binds[0][1])
        return None
