"""NXC-backed SMB module."""

from cred_spray.modules.nxc_base import NxcModule


class NxcSMBModule(NxcModule):
    name = "nxc_smb"
    nxc_protocol = "smb"
    default_port = 445
    alternate_ports = [139]

    def _verify_extra_args(self, **kwargs) -> list:
        # Enumerate shares during verify_access so the proof string lists
        # accessible shares (matches the native smb module's output) instead
        # of echoing the credentials back.
        return ["--shares"]
