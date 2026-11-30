"""Server Storage persistence for salted scrypt User credentials and --reset lifecycle."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import UTC, datetime
import json
import os
from pathlib import Path
import shutil

from lanstream.protocol import RegistrationStatus
from lanstream.security import (
    SaltedPasswordHash,
    hash_user_password,
    verify_user_password,
)

USERS_STORAGE_FILENAME: str = "users.json"


class InvalidUserPasswordError(Exception):
    """Raised when a returning User provides an incorrect password."""


@dataclass(frozen=True)
class PersistedUserRecord:
    """Persisted credential metadata for a single registered User."""

    username: str
    password_hash: SaltedPasswordHash
    registered_at_iso: str

    def to_dictionary(self) -> dict[str, str]:
        """Convert this User record into its JSON-serializable dictionary shape."""
        return {
            "username": self.username,
            "password_salt_hex": self.password_hash.password_salt_hex,
            "password_scrypt_hash_hex": self.password_hash.password_scrypt_hash_hex,
            "registered_at_iso": self.registered_at_iso,
        }

    @classmethod
    def from_dictionary(cls, raw_record: dict[str, object]) -> PersistedUserRecord:
        """Validate and reconstruct a PersistedUserRecord from users.json."""
        username = raw_record.get("username")
        password_salt_hex = raw_record.get("password_salt_hex")
        password_scrypt_hash_hex = raw_record.get("password_scrypt_hash_hex")
        registered_at_iso = raw_record.get("registered_at_iso")
        if (
            not isinstance(username, str)
            or not username
            or not isinstance(password_salt_hex, str)
            or not isinstance(password_scrypt_hash_hex, str)
            or not isinstance(registered_at_iso, str)
        ):
            raise ValueError("Malformed User record in Server Storage users.json.")
        return cls(
            username=username,
            password_hash=SaltedPasswordHash(
                password_salt_hex=password_salt_hex,
                password_scrypt_hash_hex=password_scrypt_hash_hex,
            ),
            registered_at_iso=registered_at_iso,
        )


class ServerStorage:
    """Persistent Server Storage managing registered User credentials in server_data/."""

    def __init__(
        self,
        storage_directory: Path,
        *,
        should_reset_storage: bool = False,
    ) -> None:
        """Initialize Server Storage path and per-User concurrency synchronization."""
        self._storage_directory: Path = storage_directory
        self._should_reset_storage: bool = should_reset_storage
        self._users_file_path: Path = storage_directory / USERS_STORAGE_FILENAME
        self._users_by_username: dict[str, PersistedUserRecord] = {}
        self._persistence_lock: asyncio.Lock = asyncio.Lock()
        self._username_locks: dict[str, asyncio.Lock] = {}

    @property
    def storage_directory(self) -> Path:
        """Return the root filesystem directory for Server Storage."""
        return self._storage_directory

    def get_username_lock(self, username: str) -> asyncio.Lock:
        """Return the per-username asyncio.Lock serializing login and registration."""
        existing_lock = self._username_locks.get(username)
        if existing_lock is None:
            existing_lock = asyncio.Lock()
            self._username_locks[username] = existing_lock
        return existing_lock

    async def initialize(self) -> None:
        """Prepare the Server Storage directory, applying --reset if requested, and load Users."""
        await asyncio.to_thread(self._initialize_filesystem_and_load_users_sync)

    async def authenticate_or_register_user(
        self,
        username: str,
        plaintext_password: str,
    ) -> RegistrationStatus:
        """Verify an existing User's password or auto-register a new User with salted scrypt."""
        existing_user_record = self._users_by_username.get(username)
        if existing_user_record is not None:
            is_password_valid = await asyncio.to_thread(
                verify_user_password,
                plaintext_password,
                existing_user_record.password_hash,
            )
            if not is_password_valid:
                raise InvalidUserPasswordError("Invalid username or password")
            return RegistrationStatus.LOGGED_IN

        salted_password_hash = await asyncio.to_thread(
            hash_user_password,
            plaintext_password,
        )
        registered_timestamp_iso = (
            datetime.now(tz=UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        )
        new_user_record = PersistedUserRecord(
            username=username,
            password_hash=salted_password_hash,
            registered_at_iso=registered_timestamp_iso,
        )
        async with self._persistence_lock:
            self._users_by_username[username] = new_user_record
            serialized_users_snapshot = {
                "users": {
                    registered_username: record.to_dictionary()
                    for registered_username, record in sorted(
                        self._users_by_username.items()
                    )
                }
            }
            await asyncio.to_thread(
                self._write_users_file_atomically_sync,
                serialized_users_snapshot,
            )
        return RegistrationStatus.REGISTERED

    def _initialize_filesystem_and_load_users_sync(self) -> None:
        """Synchronously reset (when configured), create directories, and load users.json."""
        if self._should_reset_storage and self._storage_directory.exists():
            shutil.rmtree(self._storage_directory)

        self._storage_directory.mkdir(parents=True, exist_ok=True)
        self._users_by_username.clear()

        if not self._users_file_path.is_file():
            self._write_users_file_atomically_sync({"users": {}})
            return

        raw_json_text = self._users_file_path.read_text(encoding="utf-8")
        decoded_root = json.loads(raw_json_text)
        if not isinstance(decoded_root, dict):
            raise ValueError("Server Storage users.json root must be a JSON object.")

        raw_users_mapping = decoded_root.get("users", {})
        if not isinstance(raw_users_mapping, dict):
            raise ValueError("Server Storage users.json 'users' field must be an object.")

        for stored_username, raw_user_object in raw_users_mapping.items():
            if not isinstance(stored_username, str) or not isinstance(raw_user_object, dict):
                raise ValueError("Malformed entry in Server Storage users.json.")
            parsed_record = PersistedUserRecord.from_dictionary(raw_user_object)
            self._users_by_username[stored_username] = parsed_record

    def _write_users_file_atomically_sync(
        self,
        serialized_users_snapshot: dict[str, object],
    ) -> None:
        """Write users.json to a staging file and atomically replace on disk."""
        staging_file_path = self._storage_directory / f"{USERS_STORAGE_FILENAME}.staging"
        formatted_json_text = json.dumps(
            serialized_users_snapshot,
            indent=2,
            ensure_ascii=False,
        )
        staging_file_path.write_text(formatted_json_text, encoding="utf-8")
        os.replace(staging_file_path, self._users_file_path)
