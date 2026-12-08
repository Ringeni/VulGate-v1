"""Raw TCP HTTP/1.1 transport supporting body, chunked encoding, malformed bytes, and half-close."""
from __future__ import annotations

import base64
import hashlib
from pathlib import Path
import re
import socket
import struct
import time
from typing import Any

MAX_BODY_READ = 65536
DYNAMIC_HEADERS = frozenset({'date', 'etag', 'last-modified', 'server', 'connection', 'keep-alive'})


def normalize_body(body: bytes, root: Path | str | None = None) -> bytes:
    out = re.sub(rb'nginx/[0-9.]+', b'nginx/VER', body)
    if root is not None:
        root_bytes = str(root).encode('utf-8', errors='ignore')
        if root_bytes:
            out = out.replace(root_bytes, b'@ROOT@')
    return out


def _extract_body_bytes(step: dict[str, Any]) -> bytes:
    if step.get('body_b64'):
        return base64.b64decode(str(step['body_b64']))
    body = step.get('body')
    if body is None:
        return b''
    if isinstance(body, bytes):
        return body
    return str(body).encode('utf-8')


def _encode_chunked(data: bytes, chunk_size: int = 8) -> bytes:
    size = max(1, int(chunk_size))
    parts: list[bytes] = []
    for idx in range(0, len(data), size):
        piece = data[idx:idx + size]
        parts.append(f'{len(piece):x}\r\n'.encode('ascii') + piece + b'\r\n')
    parts.append(b'0\r\n\r\n')
    return b''.join(parts)


def build_raw_http_bytes(port: int, step: dict[str, Any]) -> bytes:
    if step.get('raw_bytes_b64'):
        return base64.b64decode(str(step['raw_bytes_b64']))
    method = str(step.get('method', 'GET')).upper()
    path = str(step.get('path', '/'))
    headers_in = step.get('headers') or {}
    body = _extract_body_bytes(step)
    chunked = bool(step.get('chunked'))

    header_lines: list[tuple[str, str]] = []
    seen_lower: set[str] = set()
    if isinstance(headers_in, list):
        for pair in headers_in:
            if isinstance(pair, (list, tuple)) and len(pair) == 2:
                k, v = str(pair[0]), str(pair[1])
                header_lines.append((k, v))
                seen_lower.add(k.lower())
    elif isinstance(headers_in, dict):
        for k, v in headers_in.items():
            ks, vs = str(k), str(v)
            header_lines.append((ks, vs))
            seen_lower.add(ks.lower())

    if 'host' not in seen_lower:
        header_lines.insert(0, ('Host', f'127.0.0.1:{port}'))
    if 'connection' not in seen_lower:
        header_lines.append(('Connection', 'close'))

    payload = body
    if chunked:
        if 'transfer-encoding' not in seen_lower:
            header_lines.append(('Transfer-Encoding', 'chunked'))
        payload = _encode_chunked(body, int(step.get('chunk_size', 8)))
    elif body or method in ('POST', 'PUT', 'PATCH'):
        if 'content-length' not in seen_lower and 'transfer-encoding' not in seen_lower:
            header_lines.append(('Content-Length', str(len(body))))

    lines = [f'{method} {path} HTTP/1.1\r\n'.encode('latin-1', errors='replace')]
    for k, v in header_lines:
        lines.append(f'{k}: {v}\r\n'.encode('latin-1', errors='replace'))
    lines.append(b'\r\n')
    if payload:
        lines.append(payload)
    return b''.join(lines)


def _recv_until(sock: socket.socket, marker: bytes, limit: int = 32768) -> tuple[bytes, bytes]:
    buf = bytearray()
    while len(buf) < limit:
        idx = buf.find(marker)
        if idx >= 0:
            end = idx + len(marker)
            return bytes(buf[:idx]), bytes(buf[end:])
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf), b''


def _recv_exact(sock: socket.socket, initial: bytes, needed: int) -> bytes:
    buf = bytearray(initial[:needed])
    while len(buf) < needed:
        chunk = sock.recv(min(4096, needed - len(buf)))
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf[:needed])


def _recv_eof(sock: socket.socket, initial: bytes, limit: int = MAX_BODY_READ) -> bytes:
    buf = bytearray(initial[:limit])
    while len(buf) < limit:
        try:
            chunk = sock.recv(min(4096, limit - len(buf)))
        except socket.timeout:
            break
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf[:limit])


def _recv_chunked(sock: socket.socket, initial: bytes, limit: int = MAX_BODY_READ) -> bytes:
    buf = bytearray(initial)
    out = bytearray()

    def ensure(n: int) -> bool:
        while len(buf) < n:
            chunk = sock.recv(4096)
            if not chunk:
                return False
            buf.extend(chunk)
        return True

    while len(out) < limit:
        while b'\r\n' not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                return bytes(out[:limit])
            buf.extend(chunk)
        crlf = buf.find(b'\r\n')
        size_line = bytes(buf[:crlf]).split(b';', 1)[0].strip()
        del buf[:crlf + 2]
        try:
            chunk_len = int(size_line, 16)
        except ValueError:
            break
        if chunk_len == 0:
            break
        if not ensure(chunk_len + 2):
            out.extend(buf[:chunk_len])
            break
        out.extend(buf[:chunk_len])
        del buf[:chunk_len + 2]
    return bytes(out[:limit])


def send_raw_http(
    port: int,
    step: dict[str, Any],
    root: Path | str | None = None,
    timeout: float = 1.5,
) -> dict[str, Any]:
    started = time.time()
    raw_req = build_raw_http_bytes(port, step)
    method = str(step.get('method', 'GET')).upper()
    disconnect_at = int(step.get('disconnect_after_bytes') or 0)

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(('127.0.0.1', int(port)))
        if disconnect_at > 0:
            sock.sendall(raw_req[:disconnect_at])
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
            sock.close()
            return {
                'status': -1,
                'disconnected': True,
                'len': 0,
                'sha': '',
                'seconds': round(time.time() - started, 3),
            }

        sock.sendall(raw_req)
        raw_head, rest = _recv_until(sock, b'\r\n\r\n')
        if not raw_head:
            return {
                'status': 0,
                'error': 'EmptyReply',
                'seconds': round(time.time() - started, 3),
            }

        head_lines = raw_head.split(b'\r\n')
        status_parts = head_lines[0].split(None, 2)
        if len(status_parts) < 2 or not status_parts[1].isdigit():
            return {
                'status': 0,
                'error': 'MalformedStatusLine',
                'seconds': round(time.time() - started, 3),
            }
        status = int(status_parts[1])
        resp_headers: dict[str, str] = {}
        for line in head_lines[1:]:
            if b':' in line:
                k, v = line.split(b':', 1)
                resp_headers[k.decode('latin-1', errors='replace').strip().lower()] = (
                    v.decode('latin-1', errors='replace').strip()
                )

        if method == 'HEAD' or status in (204, 304) or (100 <= status < 200):
            body = b''
        elif 'chunked' in resp_headers.get('transfer-encoding', '').lower():
            body = _recv_chunked(sock, rest, MAX_BODY_READ)
        elif 'content-length' in resp_headers and resp_headers['content-length'].isdigit():
            clen = min(int(resp_headers['content-length']), MAX_BODY_READ)
            body = _recv_exact(sock, rest, clen)
        else:
            body = _recv_eof(sock, rest, MAX_BODY_READ)

        norm = normalize_body(body, root)
        stable_headers = {
            k: v for k, v in resp_headers.items() if k not in DYNAMIC_HEADERS
        }
        return {
            'status': status,
            'len': len(norm),
            'sha': hashlib.sha256(norm).hexdigest()[:16],
            'body_preview': norm[:256].decode('latin-1', errors='replace'),
            'location': stable_headers.get('location', ''),
            'seconds': round(time.time() - started, 3),
        }
    except Exception as exc:
        return {
            'status': 0,
            'error': type(exc).__name__,
            'seconds': round(time.time() - started, 3),
        }
    finally:
        try:
            sock.close()
        except Exception:
            pass
