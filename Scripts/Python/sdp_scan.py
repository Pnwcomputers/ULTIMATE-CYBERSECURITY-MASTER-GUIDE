# License: none granted. From violent-python3 (chapter05/sdp_scan.py), code for Violent Python by TJ O'Connor; see NOTICE.md.
# Requires PyBluez (`import bluetooth`). Upstream marks PyBluez "not under development";
# its last PyPI release is 0.23 (2019-12-28). On Debian/Kali use the distro package
# python3-bluez. Use only against Bluetooth devices you own or are authorized to test.
from bluetooth import *


def sdp_browse(addr):
    services = find_service(address=addr)
    for service in services:
        name = service['name']
        proto = service['protocol']
        port = str(service['port'])
        print(f'[+] Found {str(name)} on {str(proto)}: {port}')


if __name__ == '__main__':
    sdp_browse('00:16:38:DE:AD:11')
