# License: none granted. From violent-python3 (chapter05/rfcomm_scan.py), code for Violent Python by TJ O'Connor; see NOTICE.md.
# Requires PyBluez (`import bluetooth`). Upstream marks PyBluez "not under development";
# its last PyPI release is 0.23 (2019-12-28). On Debian/Kali use the distro package
# python3-bluez. Use only against Bluetooth devices you own or are authorized to test.
from bluetooth import *


def rfcomm_con(addr, port):
    with BluetoothSocket(RFCOMM) as sock:
        try:
            sock.connect((addr, port))
            print(f'[+] RFCOMM Port {str(port)} open')
        except Exception as e:
            print(f'{"":>3}[-] Exception: {e.__class__.__name__}')
            print(f'{"":>3}[-] RFCOMM Port {str(port)} closed')


if __name__ == '__main__':
    for _port in range(1, 30):
        rfcomm_con('00:16:38:DE:AD:11', _port)
