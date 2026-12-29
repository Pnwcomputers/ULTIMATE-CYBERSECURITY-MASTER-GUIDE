# License: none granted. From violent-python3 (chapter05/bt_scan.py), code for Violent Python by TJ O'Connor; see NOTICE.md.
# Requires PyBluez (`import bluetooth`). Upstream marks PyBluez "not under development";
# its last PyPI release is 0.23 (2019-12-28). On Debian/Kali use the distro package
# python3-bluez. Use only against Bluetooth devices you own or are authorized to test.
import time
from bluetooth import *


def find_devs():
    already_found = []
    found_devs = discover_devices(lookup_names=True)
    for addr, name in found_devs:
        if addr not in already_found:
            print(f'[*] Found Bluetooth Device: {str(name)}')
            print(f'[+] MAC Address: {str(addr)}')
            already_found.append(addr)


if __name__ == '__main__':
    while True:
        try:
            find_devs()
            time.sleep(5)
        except KeyboardInterrupt:
            exit(0)
