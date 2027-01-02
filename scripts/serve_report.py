#!/usr/bin/env python3
"""Serve a directory over HTTP on IPv4 and IPv6 at once. Used by "make serve".

Usage: python3 -I scripts/serve_report.py [--bind ADDR] [--port N] [--directory DIR]

  --bind '*'        (default) listen on every address: 0.0.0.0 and :: (IPv6).
                    http://localhost:PORT/ works whichever one localhost resolves to.
  --bind 0.0.0.0    IPv4 only.
  --bind 127.0.0.1  this machine only.

If the machine has no IPv6, "*" falls back to 0.0.0.0.
"""
import argparse
import functools
import http.server
import socket


class DualStackServer(http.server.ThreadingHTTPServer):
    """One IPv6 socket that also accepts IPv4 (IPV6_V6ONLY off)."""
    address_family = socket.AF_INET6

    def server_bind(self):
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        super().server_bind()


class V4Server(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET


class V6Server(DualStackServer):
    pass


def lan_address():
    """The address this machine uses to reach the LAN. No packet is sent."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('192.0.2.1', 9))
        return s.getsockname()[0]
    except OSError:
        return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--bind', default='*')
    ap.add_argument('--port', type=int, default=8765)
    ap.add_argument('--directory', default='.')
    a = ap.parse_args()

    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=a.directory)
    bind = a.bind
    if bind in ('*', '', '::'):
        try:
            srv = DualStackServer(('::', a.port), handler)
            where = 'all addresses (IPv4 and IPv6)'
        except OSError as e:
            if e.errno in (97, 47, 10047):        # no IPv6 on this machine
                srv = V4Server(('0.0.0.0', a.port), handler)
                where = 'all IPv4 addresses (no IPv6 here)'
            else:
                raise
    elif ':' in bind:
        srv = V6Server((bind, a.port), handler)
        where = bind
    else:
        srv = V4Server((bind, a.port), handler)
        where = bind

    print(f'Listening on {where}, port {a.port}')
    print(f'  http://localhost:{a.port}/')
    if bind in ('*', '', '::', '0.0.0.0'):
        lan = lan_address()
        if lan:
            print(f'  http://{lan}:{a.port}/')
    print('Ctrl-C to stop', flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print()


if __name__ == '__main__':
    main()
