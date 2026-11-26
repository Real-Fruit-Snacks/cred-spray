"""Base class for NetExec (nxc) backed service modules."""

import re
import shutil
import subprocess

from cred_spray.core.models import Credential, Target
from cred_spray.modules.base import ServiceModule


class NxcModule(ServiceModule):
    """Base class for modules that shell out to nxc."""

    nxc_protocol: str = ""

    def test_credential(
        self,
        target: Target,
        credential: Credential,
        timeout: int = 5,
        **kwargs,
    ) -> bool:
        if not shutil.which("nxc"):
            raise RuntimeError(
                "NetExec (nxc) not found in PATH. Install with: apt install netexec / pipx install netexec"
            )

        cmd = ["nxc", self.nxc_protocol, target.host]

        port = target.port or self.default_port
        if target.port:
            cmd += ["--port", str(port)]

        cmd += ["-u", credential.username]
        if credential.is_hash:
            cmd += ["-H", credential.nthash]
        else:
            cmd += ["-p", credential.password]

        domain = kwargs.get("domain")
        if domain:
            cmd += ["-d", domain]

        # Protocol-specific flags
        extra = self._extra_args(**kwargs)
        if extra:
            cmd.extend(extra)

        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout + 15,
            )
        except subprocess.TimeoutExpired as exc:
            raise TimeoutError(f"nxc {self.nxc_protocol} {target.host}:{port} timed out") from exc

        from cred_spray.core.errors import AccountLockedError

        output = f"{result.stdout}\n{result.stderr}"
        lowered = output.lower()
        if any(marker in lowered for marker in ("account_locked_out", "account is locked", "client_revoked")):
            raise AccountLockedError("NetExec reported an account lockout or revocation")
        for line in output.splitlines():
            if "(Guest)" in line:
                return False
            if "[+]" in line:
                return True
        failure_markers = (
            "status_logon_failure",
            "logon_failure",
            "authentication failed",
            "login failed",
            "invalid credentials",
            "bad password",
            "wrong password",
            "access_denied",
        )
        if any(marker in lowered for marker in failure_markers):
            return False
        if "timed out" in lowered or "timeout" in lowered:
            raise TimeoutError(f"nxc {self.nxc_protocol} {target.host}:{port} timed out")
        if "connection refused" in lowered or "actively refused" in lowered:
            raise ConnectionRefusedError(f"nxc connection to {target.host}:{port} was refused")
        detail = next((line.strip() for line in output.splitlines() if line.strip()), "no diagnostic output")
        raise RuntimeError(
            f"nxc {self.nxc_protocol} result was inconclusive (exit {result.returncode}): {detail}"
        )

    def verify_access(
        self,
        target: Target,
        credential: Credential,
        timeout: int = 5,
        **kwargs,
    ) -> str | None:
        """Re-run nxc and capture output details (Pwn3d!, shares, etc.)."""
        if not shutil.which("nxc"):
            return None

        cmd = ["nxc", self.nxc_protocol, target.host]
        port = target.port or self.default_port
        if target.port:
            cmd += ["--port", str(port)]
        cmd += ["-u", credential.username]
        if credential.is_hash:
            cmd += ["-H", credential.nthash]
        else:
            cmd += ["-p", credential.password]

        domain = kwargs.get("domain")
        if domain:
            cmd += ["-d", domain]

        extra = self._verify_extra_args(**kwargs)
        if extra:
            cmd.extend(extra)

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 15)
        except subprocess.TimeoutExpired:
            return None

        # Collect useful post-auth evidence from nxc's output.
        # Avoid returning the raw "[+] DOMAIN\user:password" line as proof —
        # it echoes the password back into logs and output files, and it's
        # not actually "evidence" of anything beyond bind success.
        password = credential.password or ""
        nthash = credential.nthash or ""
        auth_ok = False
        pwn3d = False
        pwn3d_tail = ""
        shares: list[str] = []
        in_share_table = False

        def _contains_secret(text: str) -> bool:
            return bool((password and password in text) or (nthash and nthash in text))

        for raw in result.stdout.splitlines():
            line = raw.strip()
            if not line:
                continue
            if "(Guest)" in line:
                return None  # guest fallback, not real auth

            # nxc success marker
            if "[+]" in line:
                after = line.split("[+]", 1)[1].strip()
                auth_ok = True
                if "Pwn3d!" in after:
                    pwn3d = True
                    pwn3d_tail = after.split("Pwn3d!", 1)[1].strip(" ()")
                continue

            # SMB --shares table parsing: after "Enumerated shares" nxc prints
            # a "Share | Permissions | Remark" header, then one row per share.
            if "Enumerated shares" in line:
                in_share_table = True
                continue
            if in_share_table:
                # Strip the leading "SMB IP PORT HOST" columns if present
                parts = line.split(None, 4)
                tail = parts[-1] if len(parts) >= 5 else line
                if not tail or _contains_secret(tail):
                    continue
                if "Share" in tail and "Permissions" in tail and "Remark" in tail:
                    continue  # header row
                if tail.startswith("---"):
                    continue  # separator
                # First whitespace-delimited token is the share name
                share_name = tail.split()[0] if tail.split() else ""
                if share_name and share_name not in shares:
                    shares.append(share_name)

        if not auth_ok:
            return None

        parts: list[str] = []
        if pwn3d:
            parts.append(f"Pwn3d! {pwn3d_tail}".strip() if pwn3d_tail else "Pwn3d!")
        if shares:
            parts.append(f"Shares: {', '.join(shares)}")
        if parts:
            return " | ".join(parts)
        # Authenticated but no additional evidence collected — say so without
        # echoing the password.
        return f"{self.nxc_protocol} bind OK"

    def _extra_args(self, **kwargs) -> list:
        """Override in subclasses to add protocol-specific nxc flags."""
        return []

    def _verify_extra_args(self, **kwargs) -> list:
        """Extra nxc flags used only for verify_access (not the fast probe).

        Default is the same as _extra_args; subclasses can override to pass
        evidence-producing flags (e.g. --shares for SMB) that are too
        expensive to run on every probe.
        """
        return self._extra_args(**kwargs)


def discover_domain(host: str, timeout: int = 5) -> str | None:
    """Use nxc smb to discover the domain name from a target.

    Returns the domain string (e.g. 'CORP.LOCAL') or None.
    """
    if not shutil.which("nxc"):
        return None

    try:
        result = subprocess.run(
            ["nxc", "smb", host],
            capture_output=True,
            text=True,
            timeout=timeout + 10,
        )
    except subprocess.TimeoutExpired:
        return None

    for line in result.stdout.splitlines():
        # nxc outputs: (domain:CORP.LOCAL)
        match = re.search(r"\(domain:([^)]+)\)", line)
        if match:
            domain = match.group(1)
            if domain and domain != "":
                return domain
    return None
