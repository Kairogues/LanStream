"""Server Storage persistence for User credentials, bounded chat history, and --reset."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import UTC, datetime
import json
import os
from pathlib import Path
import shutil

from lanstream.protocol import (
    ChatMessageRecord,
    ChatScope,
    FileCardRecord,
    FileTransferMetadata,
    RegistrationStatus,
    encode_json_payload_bytes,
    validate_file_identifier,
    validate_username,
)
from lanstream.security import (
    SaltedPasswordHash,
    hash_user_password,
    verify_user_password,
)
from lanstream.server.configuration import (
    DEFAULT_MAXIMUM_HISTORY_MESSAGES_PER_THREAD_COUNT,
)
from lanstream.transport import verify_and_replace_part_file_sync

USERS_STORAGE_FILENAME: str = "users.json"
HISTORY_STORAGE_FILENAME: str = "history.json"
FILES_STORAGE_SUBDIRECTORY_NAME: str = "files"
MAXIMUM_HISTORY_SYNC_JSON_BYTES: int = 786_432


def format_current_utc_timestamp_iso() -> str:
    """Return the current UTC timestamp formatted as ISO-8601 `YYYY-MM-DDTHH:MM:SSZ`."""
    return datetime.now(tz=UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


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


def _normalize_direct_user_pair_key(
    first_username: str,
    second_username: str,
) -> tuple[str, str]:
    """Return a canonical sorted `(username_a, username_b)` key for Direct Message storage."""
    if first_username <= second_username:
        return (first_username, second_username)
    return (second_username, first_username)


class ServerStorage:
    """Persistent Server Storage managing User credentials and bounded recent chat history."""

    def __init__(
        self,
        storage_directory: Path,
        *,
        should_reset_storage: bool = False,
        maximum_history_messages_per_thread_count: int = (
            DEFAULT_MAXIMUM_HISTORY_MESSAGES_PER_THREAD_COUNT
        ),
    ) -> None:
        """Initialize Server Storage paths, bounded retention limits, and concurrency locks."""
        if maximum_history_messages_per_thread_count < 1:
            raise ValueError("maximum_history_messages_per_thread_count must be >= 1.")
        self._storage_directory: Path = storage_directory
        self._should_reset_storage: bool = should_reset_storage
        self._maximum_history_messages_per_thread_count: int = (
            maximum_history_messages_per_thread_count
        )
        self._users_file_path: Path = storage_directory / USERS_STORAGE_FILENAME
        self._history_file_path: Path = storage_directory / HISTORY_STORAGE_FILENAME
        self._files_directory: Path = storage_directory / FILES_STORAGE_SUBDIRECTORY_NAME
        self._users_by_username: dict[str, PersistedUserRecord] = {}
        self._global_room_messages: list[ChatMessageRecord] = []
        self._direct_messages_by_user_pair: dict[
            tuple[str, str],
            list[ChatMessageRecord],
        ] = {}
        self._recorded_message_ids: set[str] = set()
        self._ordered_file_cards: list[FileCardRecord] = []
        self._file_cards_by_id: dict[str, FileCardRecord] = {}
        self._persistence_lock: asyncio.Lock = asyncio.Lock()
        self._username_locks: dict[str, asyncio.Lock] = {}

    @property
    def storage_directory(self) -> Path:
        """Return the root filesystem directory for Server Storage."""
        return self._storage_directory

    @property
    def files_directory(self) -> Path:
        """Return the `server_data/files/` directory storing committed uploaded files."""
        return self._files_directory

    def get_username_lock(self, username: str) -> asyncio.Lock:
        """Return the per-username asyncio.Lock serializing login and registration."""
        existing_lock = self._username_locks.get(username)
        if existing_lock is None:
            existing_lock = asyncio.Lock()
            self._username_locks[username] = existing_lock
        return existing_lock

    async def initialize(self) -> None:
        """Prepare the Server Storage directory, applying --reset if requested, and load state."""
        await asyncio.to_thread(self._initialize_filesystem_and_load_state_sync)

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
        new_user_record = PersistedUserRecord(
            username=username,
            password_hash=salted_password_hash,
            registered_at_iso=format_current_utc_timestamp_iso(),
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
                self._write_json_file_atomically_sync,
                self._users_file_path,
                serialized_users_snapshot,
            )
        return RegistrationStatus.REGISTERED

    async def append_chat_message(self, chat_message: ChatMessageRecord) -> bool:
        """Persist a Global Room or Direct Message record, returning False if already stored."""
        async with self._persistence_lock:
            if chat_message.message_id in self._recorded_message_ids:
                return False

            if chat_message.scope == ChatScope.GLOBAL:
                self._append_bounded_record(self._global_room_messages, chat_message)
            else:
                assert chat_message.recipient_username is not None
                user_pair_key = _normalize_direct_user_pair_key(
                    chat_message.sender_username,
                    chat_message.recipient_username,
                )
                pair_messages = self._direct_messages_by_user_pair.setdefault(
                    user_pair_key,
                    [],
                )
                self._append_bounded_record(pair_messages, chat_message)

            serialized_history_snapshot = self._serialize_history_snapshot()
            await asyncio.to_thread(
                self._write_json_file_atomically_sync,
                self._history_file_path,
                serialized_history_snapshot,
            )
            return True

    def create_temporary_part_file_path(
        self,
        file_id: str,
        *,
        session_id: int | None = None,
        stream_id: int | None = None,
    ) -> Path:
        """Return a unique staging `.part` path inside `server_data/files/` for a validated file_id."""
        validated_file_id = validate_file_identifier(file_id)
        if session_id is not None and stream_id is not None:
            return self._files_directory / f"{validated_file_id}.s{session_id}_t{stream_id}.part"
        return self._files_directory / f"{validated_file_id}.part"

    async def commit_uploaded_file(
        self,
        *,
        temporary_part_file_path: Path,
        metadata: FileTransferMetadata,
        sender_username: str,
    ) -> FileCardRecord | None:
        """Verify `.part` byte length + streaming SHA-256, atomically commit, and persist FileCardRecord."""
        validated_file_id = validate_file_identifier(metadata.file_id)
        final_stored_file_path = self._files_directory / validated_file_id

        async with self._persistence_lock:
            if (
                validated_file_id in self._file_cards_by_id
                or final_stored_file_path.exists()
            ):
                await asyncio.to_thread(temporary_part_file_path.unlink, True)
                return None

            is_verified_and_committed = await asyncio.to_thread(
                verify_and_replace_part_file_sync,
                part_file_path=temporary_part_file_path,
                destination_file_path=final_stored_file_path,
                expected_file_size_bytes=metadata.file_size_bytes,
                expected_sha256_hex_digest=metadata.sha256_hex_digest,
            )
            if not is_verified_and_committed:
                return None

            committed_file_card = FileCardRecord(
                file_id=validated_file_id,
                filename=metadata.filename,
                file_size_bytes=metadata.file_size_bytes,
                sender_username=sender_username,
                scope=metadata.scope,
                recipient_username=metadata.recipient_username,
                sha256_hex_digest=metadata.sha256_hex_digest,
                uploaded_at_iso=format_current_utc_timestamp_iso(),
            )
            self._ordered_file_cards.append(committed_file_card)
            self._file_cards_by_id[validated_file_id] = committed_file_card
            serialized_history_snapshot = self._serialize_history_snapshot()
            await asyncio.to_thread(
                self._write_json_file_atomically_sync,
                self._history_file_path,
                serialized_history_snapshot,
            )
            return committed_file_card

    def resolve_stored_file_for_user(
        self,
        *,
        file_id: str,
        requesting_username: str,
    ) -> tuple[FileCardRecord, Path] | None:
        """Return `(FileCardRecord, stored_path)` when file_id exists and requesting_username may access it."""
        try:
            validated_file_id = validate_file_identifier(file_id)
        except ValueError:
            return None

        file_card_record = self._file_cards_by_id.get(validated_file_id)
        if file_card_record is None:
            return None
        if file_card_record.scope == ChatScope.DIRECT and requesting_username not in (
            file_card_record.sender_username,
            file_card_record.recipient_username,
        ):
            return None

        stored_file_path = self._files_directory / validated_file_id
        if not stored_file_path.is_file():
            return None
        return file_card_record, stored_file_path

    def build_history_sync_payload_for_user(self, username: str) -> dict[str, object]:
        """Build a 1-MiB-safe HISTORY_SYNC Control Plane dictionary scoped to username."""
        global_dictionaries: list[dict[str, object]] = [
            message_record.to_wire_dictionary()
            for message_record in self._global_room_messages
        ]
        direct_messages_for_user: dict[str, list[dict[str, object]]] = {}
        for (first_username, second_username), pair_messages in sorted(
            self._direct_messages_by_user_pair.items()
        ):
            if not pair_messages or username not in (first_username, second_username):
                continue
            other_username = (
                second_username if first_username == username else first_username
            )
            direct_messages_for_user[other_username] = [
                message_record.to_wire_dictionary() for message_record in pair_messages
            ]

        visible_file_card_dictionaries: list[dict[str, object]] = [
            file_card_record.to_wire_dictionary()
            for file_card_record in self._ordered_file_cards
            if (
                file_card_record.scope == ChatScope.GLOBAL
                or username
                in (
                    file_card_record.sender_username,
                    file_card_record.recipient_username,
                )
            )
            and (self._files_directory / file_card_record.file_id).is_file()
        ]

        candidate_payload: dict[str, object] = {
            "global_room_messages": global_dictionaries,
            "direct_messages": direct_messages_for_user,
            "file_cards": visible_file_card_dictionaries,
        }

        # Guarantee HISTORY_SYNC stays safely below the 1 MiB Control Plane frame ceiling.
        while (
            len(encode_json_payload_bytes(candidate_payload))
            > MAXIMUM_HISTORY_SYNC_JSON_BYTES
        ):
            if not self._drop_single_oldest_sync_entry(
                global_dictionaries,
                direct_messages_for_user,
                visible_file_card_dictionaries,
            ):
                break
        return candidate_payload

    @staticmethod
    def _drop_single_oldest_sync_entry(
        global_dictionaries: list[dict[str, object]],
        direct_messages_for_user: dict[str, list[dict[str, object]]],
        file_card_dictionaries: list[dict[str, object]],
    ) -> bool:
        """Trim one oldest message or File Card from the longest list to fit the wire budget."""
        longest_direct_username: str | None = None
        longest_direct_length = 0
        for other_username, thread_list in direct_messages_for_user.items():
            if len(thread_list) > longest_direct_length:
                longest_direct_length = len(thread_list)
                longest_direct_username = other_username

        if (
            len(global_dictionaries) >= longest_direct_length
            and len(global_dictionaries) >= len(file_card_dictionaries)
            and global_dictionaries
        ):
            del global_dictionaries[0]
            return True
        if (
            longest_direct_username is not None
            and longest_direct_length >= len(file_card_dictionaries)
            and longest_direct_length > 0
        ):
            target_list = direct_messages_for_user[longest_direct_username]
            del target_list[0]
            if not target_list:
                del direct_messages_for_user[longest_direct_username]
            return True
        if file_card_dictionaries:
            del file_card_dictionaries[0]
            return True
        return False

    def _append_bounded_record(
        self,
        target_message_list: list[ChatMessageRecord],
        new_message: ChatMessageRecord,
    ) -> None:
        """Append new_message and evict oldest entries beyond the configured per-thread cap."""
        target_message_list.append(new_message)
        self._recorded_message_ids.add(new_message.message_id)
        excess_message_count = (
            len(target_message_list) - self._maximum_history_messages_per_thread_count
        )
        if excess_message_count > 0:
            evicted_messages = target_message_list[:excess_message_count]
            del target_message_list[:excess_message_count]
            for evicted_message in evicted_messages:
                self._recorded_message_ids.discard(evicted_message.message_id)

    def _serialize_history_snapshot(self) -> dict[str, object]:
        """Convert in-memory Global and Direct Message history and File Cards into JSON disk layout."""
        serialized_direct_threads: list[dict[str, object]] = []
        for (first_username, second_username), pair_messages in sorted(
            self._direct_messages_by_user_pair.items()
        ):
            if not pair_messages:
                continue
            serialized_direct_threads.append(
                {
                    "usernames": [first_username, second_username],
                    "messages": [
                        message_record.to_wire_dictionary()
                        for message_record in pair_messages
                    ],
                }
            )
        return {
            "global_room_messages": [
                message_record.to_wire_dictionary()
                for message_record in self._global_room_messages
            ],
            "direct_message_threads": serialized_direct_threads,
            "file_cards": [
                file_card_record.to_wire_dictionary()
                for file_card_record in self._ordered_file_cards
            ],
        }

    def _initialize_filesystem_and_load_state_sync(self) -> None:
        """Synchronously reset (when configured), create directories, purge `.part`, and load JSON stores."""
        if self._should_reset_storage and self._storage_directory.exists():
            shutil.rmtree(self._storage_directory)

        self._storage_directory.mkdir(parents=True, exist_ok=True)
        self._files_directory.mkdir(parents=True, exist_ok=True)
        for stale_part_file_path in self._files_directory.glob("*.part"):
            try:
                stale_part_file_path.unlink(missing_ok=True)
            except OSError:
                pass
        self._load_users_file_sync()
        self._load_history_file_sync()

    def _load_users_file_sync(self) -> None:
        """Load persisted User credential records from users.json."""
        self._users_by_username.clear()
        if not self._users_file_path.is_file():
            self._write_json_file_atomically_sync(self._users_file_path, {"users": {}})
            return

        decoded_root = json.loads(self._users_file_path.read_text(encoding="utf-8"))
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

    def _load_history_file_sync(self) -> None:
        """Load bounded Global Room, Direct Message, and File Card history from history.json."""
        self._global_room_messages.clear()
        self._direct_messages_by_user_pair.clear()
        self._recorded_message_ids.clear()
        self._ordered_file_cards.clear()
        self._file_cards_by_id.clear()

        if not self._history_file_path.is_file():
            self._write_json_file_atomically_sync(
                self._history_file_path,
                self._serialize_history_snapshot(),
            )
            return

        decoded_root = json.loads(self._history_file_path.read_text(encoding="utf-8"))
        if not isinstance(decoded_root, dict):
            raise ValueError("Server Storage history.json root must be a JSON object.")

        raw_global_messages = decoded_root.get("global_room_messages", [])
        if not isinstance(raw_global_messages, list):
            raise ValueError("history.json 'global_room_messages' must be a list.")
        for raw_message_entry in raw_global_messages:
            if not isinstance(raw_message_entry, dict):
                raise ValueError("Malformed message object in history.json.")
            parsed_global = ChatMessageRecord.from_wire_dictionary(raw_message_entry)
            if parsed_global.scope != ChatScope.GLOBAL:
                raise ValueError("Global history entry must have scope='global'.")
            if parsed_global.message_id not in self._recorded_message_ids:
                self._append_bounded_record(self._global_room_messages, parsed_global)

        raw_direct_threads = decoded_root.get("direct_message_threads", [])
        if not isinstance(raw_direct_threads, list):
            raise ValueError("history.json 'direct_message_threads' must be a list.")
        for raw_thread_entry in raw_direct_threads:
            if not isinstance(raw_thread_entry, dict):
                raise ValueError("Malformed thread entry in history.json.")
            raw_usernames = raw_thread_entry.get("usernames")
            raw_thread_messages = raw_thread_entry.get("messages", [])
            if (
                not isinstance(raw_usernames, list)
                or len(raw_usernames) != 2
                or not isinstance(raw_usernames[0], str)
                or not isinstance(raw_usernames[1], str)
                or not isinstance(raw_thread_messages, list)
            ):
                raise ValueError("Malformed usernames or messages in history.json.")
            first_username = validate_username(raw_usernames[0])
            second_username = validate_username(raw_usernames[1])
            user_pair_key = _normalize_direct_user_pair_key(
                first_username,
                second_username,
            )
            pair_messages = self._direct_messages_by_user_pair.setdefault(
                user_pair_key,
                [],
            )
            for raw_direct_entry in raw_thread_messages:
                if not isinstance(raw_direct_entry, dict):
                    raise ValueError("Malformed Direct Message entry in history.json.")
                parsed_direct = ChatMessageRecord.from_wire_dictionary(raw_direct_entry)
                if parsed_direct.scope != ChatScope.DIRECT:
                    raise ValueError("Direct history entry must have scope='direct'.")
                if parsed_direct.message_id not in self._recorded_message_ids:
                    self._append_bounded_record(pair_messages, parsed_direct)

        raw_file_cards = decoded_root.get("file_cards", [])
        if not isinstance(raw_file_cards, list):
            raise ValueError("history.json 'file_cards' must be a list.")
        for raw_file_card_entry in raw_file_cards:
            if not isinstance(raw_file_card_entry, dict):
                raise ValueError("Malformed File Card entry in history.json.")
            parsed_file_card = FileCardRecord.from_wire_dictionary(raw_file_card_entry)
            stored_file_path = self._files_directory / parsed_file_card.file_id
            if (
                parsed_file_card.file_id not in self._file_cards_by_id
                and stored_file_path.is_file()
            ):
                self._ordered_file_cards.append(parsed_file_card)
                self._file_cards_by_id[parsed_file_card.file_id] = parsed_file_card

    @staticmethod
    def _write_json_file_atomically_sync(
        destination_file_path: Path,
        serialized_snapshot: dict[str, object],
    ) -> None:
        """Write serialized_snapshot to a staging file and atomically replace on disk."""
        staging_file_path = destination_file_path.with_name(
            f"{destination_file_path.name}.staging"
        )
        formatted_json_text = json.dumps(
            serialized_snapshot,
            indent=2,
            ensure_ascii=False,
        )
        staging_file_path.write_text(formatted_json_text, encoding="utf-8")
        os.replace(staging_file_path, destination_file_path)
