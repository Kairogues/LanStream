"""Bounded-memory disk chunk I/O and streaming SHA-256 helpers for 1-to-1 File Transfers."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import BinaryIO

STREAMING_HASH_READ_BUFFER_BYTES: int = 65_536


def compute_streaming_file_size_and_sha256_sync(source_file_path: Path) -> tuple[int, str]:
    """Compute `(file_size_bytes, sha256_hex_digest)` in 64 KiB disk reads without full-file RAM buffering."""
    if not source_file_path.is_file():
        raise FileNotFoundError(f"File does not exist: {source_file_path}")
    sha256_hasher = hashlib.sha256()
    total_read_bytes = 0
    with source_file_path.open("rb") as input_file_handle:
        while True:
            chunk_bytes = input_file_handle.read(STREAMING_HASH_READ_BUFFER_BYTES)
            if not chunk_bytes:
                break
            total_read_bytes += len(chunk_bytes)
            sha256_hasher.update(chunk_bytes)
    return total_read_bytes, sha256_hasher.hexdigest()


def verify_and_replace_part_file_sync(
    *,
    part_file_path: Path,
    destination_file_path: Path,
    expected_file_size_bytes: int,
    expected_sha256_hex_digest: str,
) -> bool:
    """Verify `.part` byte length and streaming SHA-256, then atomically replace destination_file_path."""
    try:
        actual_size_bytes, actual_sha256_hex_digest = (
            compute_streaming_file_size_and_sha256_sync(part_file_path)
        )
        if (
            actual_size_bytes != expected_file_size_bytes
            or actual_sha256_hex_digest != expected_sha256_hex_digest
        ):
            part_file_path.unlink(missing_ok=True)
            return False

        destination_file_path.parent.mkdir(parents=True, exist_ok=True)
        os.replace(part_file_path, destination_file_path)
        return True
    except (FileNotFoundError, OSError):
        try:
            part_file_path.unlink(missing_ok=True)
        except OSError:
            pass
        return False


def open_part_file_for_write_sync(part_file_path: Path) -> BinaryIO:
    """Create parent directories and open a temporary `.part` binary file for sequential writes."""
    part_file_path.parent.mkdir(parents=True, exist_ok=True)
    return part_file_path.open("wb")


def write_file_chunk_batch_sync(
    output_file_handle: BinaryIO,
    chunk_batch: list[bytes],
) -> None:
    """Write a contiguous batch of byte chunks sequentially into an open `.part` file."""
    for chunk_bytes in chunk_batch:
        output_file_handle.write(chunk_bytes)


def read_file_chunk_batch_sync(
    input_file_handle: BinaryIO,
    chunk_size_bytes: int,
    maximum_chunks_in_batch_count: int,
) -> list[bytes]:
    """Read up to maximum_chunks_in_batch_count MTU-sized chunks sequentially from an open file."""
    read_chunks: list[bytes] = []
    for _ in range(maximum_chunks_in_batch_count):
        chunk_bytes = input_file_handle.read(chunk_size_bytes)
        if not chunk_bytes:
            break
        read_chunks.append(chunk_bytes)
    return read_chunks


def flush_and_close_file_sync(output_file_handle: BinaryIO) -> None:
    """Flush buffered bytes and close a binary file handle."""
    try:
        output_file_handle.flush()
    finally:
        output_file_handle.close()


def close_and_unlink_part_file_sync(
    output_file_handle: BinaryIO | None,
    part_file_path: Path | None,
) -> None:
    """Close an open `.part` file handle if present and delete the incomplete `.part` file."""
    if output_file_handle is not None:
        try:
            output_file_handle.close()
        except OSError:
            pass
    if part_file_path is not None:
        try:
            part_file_path.unlink(missing_ok=True)
        except OSError:
            pass
