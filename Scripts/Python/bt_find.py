# License: none granted. From violent-python3 (chapter05/bt_find.py), code for Violent Python by TJ O'Connor; see NOTICE.md.
# Requires PyBluez (`import bluetooth`). Upstream marks PyBluez "not under development";
# its last PyPI release is 0.23 (2019-12-28). On Debian/Kali use the distro package
# python3-bluez. Use only against Bluetooth devices you own or are authorized to test.
import time
from bluetooth import *
from datetime import datetime


def find_tgt(tgt_name):
    found_devs = discover_devices(lookup_names=True)
    for addr, name in found_devs:
        if tgt_name == name:
            print(f'[*] Found Target Device: {tgt_name}')
            print(f'[+] With MAC Address: {addr}')
            print(f'[+] Time is: {str(datetime.now())}')


if __name__ == '__main__':
    _tgt_name = 'TJ iPhone'
    while True:
        try:
            print(f'[-] Scanning for Bluetooth Device: {_tgt_name}')
            find_tgt(_tgt_name)
            time.sleep(5)
        except KeyboardInterrupt:
            exit(0)
