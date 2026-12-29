import argparse
import socket
import threading


SCREEN_LOCK = threading.Lock()


def port_scan(tgt_host, tgt_ports):
    try:
        tgt_ip = socket.gethostbyname(tgt_host)
    except (socket.gaierror, socket.herror):  # gethostbyname raises gaierror
        print(f'[-] Cannot resolve {tgt_host}: Unknown host')
        return

    try:
        tgt_name = socket.gethostbyaddr(tgt_ip)
        print(f'\n[+] Scan Results for: {tgt_name[0]}')
    except socket.herror:
        print(f'\n[+] Scan Results for: {tgt_ip}')

    socket.setdefaulttimeout(1)

    for ports in tgt_ports:
        t = threading.Thread(target=conn_scan, args=(tgt_host, int(ports)))
        t.start()


def conn_scan(tgt_host, tgt_port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as conn_skt:
        try:
            conn_skt.connect((tgt_host, tgt_port))
        except ConnectionRefusedError:
            state, results = 'closed', None
        except TimeoutError:
            state, results = 'filtered (no answer)', None
        except OSError as err:
            state, results = f'error ({err})', None
        else:
            # Connected means open. Many services say nothing until spoken to,
            # so a missing banner must not turn an open port into a closed one.
            state = 'open'
            try:
                conn_skt.send(b'ViolentPython\r\n')
                results = conn_skt.recv(100).decode('utf-8', errors='replace')
            except OSError:
                results = ''
    with SCREEN_LOCK:
        print(f"[{'+' if state == 'open' else '-'}] {tgt_port}/tcp {state}")
        if state == 'open':
            print(f"   [>] {results or '(no banner)'}")


if __name__ == '__main__':
    parser = argparse.ArgumentParser(
        usage='port_scan.py TARGET_HOST -p TARGET_PORTS'
              '\nexample: python3 port_scan.py scanme.nmap.org -p 21,80')

    parser.add_argument('tgt_host', type=str, metavar='TARGET_HOST',
                        help='specify target host (IP address or domain name)')
    parser.add_argument('-p', required=True, type=str, metavar='TARGET_PORTS',
                        help='specify target port[s] separated by comma '
                             '(no spaces)')
    args = parser.parse_args()

    args.tgt_ports = str(args.p).split(',')
    port_scan(args.tgt_host, args.tgt_ports)
