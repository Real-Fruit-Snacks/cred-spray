"""WMI service module — thin NxcModule subclass.

WMI has no clean pure-Python option; both this native-named module and
nxc_wmi shell out to NetExec. Historically they had duplicated code, which
meant the password-echo proof-string bug had to be fixed twice. Now the
native 'wmi' module just subclasses NxcModule so every fix lands once.
"""

from cred_spray.modules.nxc_base import NxcModule


class WMIModule(NxcModule):
    name = "wmi"
    nxc_protocol = "wmi"
    default_port = 135
    alternate_ports = []
