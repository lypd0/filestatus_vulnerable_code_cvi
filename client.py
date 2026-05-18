#!/usr/bin/env python3

import argparse
import socket
import struct
import sys


MAGIC_REQ = b"FSTS"
MAGIC_RES = b"FSTR"
VERSION = 1

OPCODES = {
    "exists": 0x01,
    "size": 0x02,
    "extension": 0x03,
    "all": 0x04,
    "custom": 0x10,
}

OPCODE_NAMES = {value: key for key, value in OPCODES.items()}

UNITS = {
    "bytes": 0x00,
    "kb": 0x01,
    "mb": 0x02,
    "gb": 0x03,
}

UNIT_NAMES = {value: key for key, value in UNITS.items()}


def hexdump(data: bytes, width: int = 16) -> str:
    lines = []

    for offset in range(0, len(data), width):
        chunk = data[offset:offset + width]
        hex_part = " ".join(f"{byte:02x}" for byte in chunk)
        ascii_part = "".join(chr(byte) if 32 <= byte <= 126 else "." for byte in chunk)

        lines.append(f"{offset:04x}  {hex_part:<{width * 3}}  {ascii_part}")

    return "\n".join(lines)


def recv_all(sock: socket.socket, length: int) -> bytes:
    data = b""

    while len(data) < length:
        chunk = sock.recv(length - len(data))

        if not chunk:
            raise ConnectionError("connection closed while receiving data")

        data += chunk

    return data


def build_request(opcode: int, unit: int, directory: str, filename: str) -> bytes:
    dir_bytes = directory.encode("utf-8")
    file_bytes = filename.encode("utf-8")

    if len(dir_bytes) == 0 or len(dir_bytes) > 1024:
        raise ValueError("directory length must be between 1 and 1024 bytes")

    if len(file_bytes) == 0 or len(file_bytes) > 255:
        raise ValueError("filename length must be between 1 and 255 bytes")

    header = struct.pack(
        "!4sBBBBHH",
        MAGIC_REQ,
        VERSION,
        opcode,
        unit,
        0,
        len(dir_bytes),
        len(file_bytes),
    )

    return header + dir_bytes + file_bytes


def print_request_verbose(packet: bytes) -> None:
    header_size = struct.calcsize("!4sBBBBHH")

    magic, version, opcode, unit, reserved, dir_len, file_len = struct.unpack(
        "!4sBBBBHH",
        packet[:header_size],
    )

    directory_start = header_size
    directory_end = directory_start + dir_len
    filename_start = directory_end
    filename_end = filename_start + file_len

    directory = packet[directory_start:directory_end].decode("utf-8", errors="replace")
    filename = packet[filename_start:filename_end].decode("utf-8", errors="replace")

    print("[verbose] request packet fields")
    print(f"  magic:       {magic!r}")
    print(f"  version:     {version}")
    print(f"  opcode:      0x{opcode:02x} ({OPCODE_NAMES.get(opcode, 'unknown')})")
    print(f"  size_unit:   0x{unit:02x} ({UNIT_NAMES.get(unit, 'unknown')})")
    print(f"  reserved:    {reserved}")
    print(f"  dir_len:     {dir_len}")
    print(f"  file_len:    {file_len}")
    print(f"  directory:   {directory}")
    print(f"  filename:    {filename}")

    print()
    print("[verbose] raw request packet")
    print(hexdump(packet))
    print()


def send_request(host: str, port: int, packet: bytes, verbose: bool = False) -> tuple[int, str]:
    with socket.create_connection((host, port), timeout=5) as sock:
        if verbose:
            print(f"[verbose] connecting to {host}:{port}")
            print(f"[verbose] sending {len(packet)} bytes")
            print()

        sock.sendall(packet)

        response_header = recv_all(sock, 8)

        magic, version, status, payload_len = struct.unpack("!4sBBH", response_header)

        if verbose:
            print("[verbose] response header fields")
            print(f"  magic:       {magic!r}")
            print(f"  version:     {version}")
            print(f"  status:      {status}")
            print(f"  payload_len: {payload_len}")
            print()

            print("[verbose] raw response header")
            print(hexdump(response_header))
            print()

        if magic != MAGIC_RES:
            raise ValueError("invalid response magic")

        if version != VERSION:
            raise ValueError(f"unsupported response version: {version}")

        payload = recv_all(sock, payload_len) if payload_len else b""

        if verbose:
            print(f"[verbose] received payload bytes: {len(payload)}")
            if payload:
                print("[verbose] raw response payload")
                print(hexdump(payload))
                print()

        return status, payload.decode("utf-8", errors="replace")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="filestatus client for querying file information over a custom protocol"
    )

    parser.add_argument("host", help="server host")
    parser.add_argument("port", type=int, help="server port")
    parser.add_argument("operation", choices=OPCODES.keys(), help="operation to perform")
    parser.add_argument("directory", help="directory to check")
    parser.add_argument("filename", help="file name to check")

    parser.add_argument(
        "--unit",
        choices=UNITS.keys(),
        default="bytes",
        help="size unit for size-related operations",
    )

    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="show the exact protocol packet being sent and the response header",
    )

    args = parser.parse_args()

    opcode = OPCODES[args.operation]
    unit = UNITS[args.unit]

    try:
        packet = build_request(opcode, unit, args.directory, args.filename)

        if args.verbose:
            print_request_verbose(packet)

        status, payload = send_request(args.host, args.port, packet, args.verbose)

        print(f"status: {status}")
        print(payload)

        return 0 if status == 0 else 1

    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())