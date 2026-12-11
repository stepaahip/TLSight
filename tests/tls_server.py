"""Local TLS/TCP servers for tests (127.0.0.1, ephemeral ports). Never touches the network."""

from __future__ import annotations

import socket
import ssl
import threading
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def write_cert_and_key(directory: Path, der: bytes, key: rsa.RSAPrivateKey) -> tuple[str, str]:
    cert_path = directory / "server.crt"
    key_path = directory / "server.key"
    cert = x509.load_der_x509_certificate(der)
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return str(cert_path), str(key_path)


class LocalServer:
    """mode: 'tls' (handshake with cert/key), 'plain' (sends text, no TLS), 'silent' (never
    accepts: TCP connects, the TLS handshake times out)."""

    def __init__(self, mode: str, cert_file: str | None = None, key_file: str | None = None):
        self.mode = mode
        self.sni_seen: list[str | None] = []
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(8)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._context: ssl.SSLContext | None = None
        if mode == "tls":
            self._context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self._context.load_cert_chain(cert_file, key_file)
            self._context.sni_callback = self._record_sni
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def _record_sni(self, _sock, server_name, _context):
        self.sni_seen.append(server_name)

    def __enter__(self) -> LocalServer:
        if self.mode != "silent":
            self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._stop.set()
        self._sock.close()
        if self._thread.is_alive():
            self._thread.join(timeout=5)

    def _serve(self) -> None:
        self._sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except TimeoutError, OSError:
                continue
            with conn:
                conn.settimeout(5)
                try:
                    if self.mode == "plain":
                        conn.sendall(b"HTTP/1.0 400 Bad Request\r\n\r\n")
                    else:
                        with self._context.wrap_socket(conn, server_side=True) as tls:
                            tls.recv(1)  # wait until the client closes
                except OSError, ssl.SSLError:
                    pass
