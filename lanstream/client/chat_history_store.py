"""Client-side in-memory conversation store and HISTORY_SYNC merger."""

from __future__ import annotations

from dataclasses import dataclass, replace
from enum import StrEnum

from lanstream.protocol import (
    ChatMessageRecord,
    ChatScope,
    DataPlanePacketError,
    FileCardRecord,
    MessageDeliveryState,
    ProtocolFrameError,
    compute_total_chunk_count,
    validate_username,
)


class FileTransferDirection(StrEnum):
    """Direction of an active or completed 1-to-1 Client File Transfer."""

    UPLOAD = "upload"
    DOWNLOAD = "download"


class FileTransferState(StrEnum):
    """Lifecycle status of a File Card in the Client workspace."""

    UPLOADING = "uploading"
    AVAILABLE = "available"
    DOWNLOADING = "downloading"
    VERIFIED = "verified"
    INTERRUPTED = "interrupted"


@dataclass(frozen=True)
class ClientFileCard:
    """Client-side File Card composing a wire FileCardRecord with live transfer progress."""

    wire_record: FileCardRecord
    stream_id: int | None = None
    transfer_direction: FileTransferDirection | None = None
    transfer_state: FileTransferState = FileTransferState.AVAILABLE
    transferred_bytes: int = 0
    transferred_chunk_count: int = 0
    total_chunk_count: int = 0
    progress_percentage: float = 0.0
    transfer_speed_megabytes_per_second: float = 0.0
    is_sha256_verified: bool = False
    download_url: str | None = None

    @property
    def file_id(self) -> str:
        """Return the unique file identifier."""
        return self.wire_record.file_id

    @property
    def filename(self) -> str:
        """Return the sanitized display filename."""
        return self.wire_record.filename

    @property
    def file_size_bytes(self) -> int:
        """Return the total file size in bytes."""
        return self.wire_record.file_size_bytes

    @property
    def sender_username(self) -> str:
        """Return the uploader's username."""
        return self.wire_record.sender_username

    @property
    def scope(self) -> ChatScope:
        """Return `global` or `direct` conversation scope."""
        return self.wire_record.scope

    @property
    def recipient_username(self) -> str | None:
        """Return the Direct Message recipient username, or None for Global Room."""
        return self.wire_record.recipient_username

    @property
    def sha256_hex_digest(self) -> str:
        """Return the 64-character lowercase SHA-256 hex digest."""
        return self.wire_record.sha256_hex_digest

    @property
    def uploaded_at_iso(self) -> str:
        """Return the UTC ISO-8601 timestamp string."""
        return self.wire_record.uploaded_at_iso

    @classmethod
    def from_wire_record(
        cls,
        wire_record: FileCardRecord,
        *,
        transfer_state: FileTransferState = FileTransferState.AVAILABLE,
    ) -> ClientFileCard:
        """Construct an available ClientFileCard from a Control Plane FileCardRecord."""
        resolved_total_chunks = compute_total_chunk_count(wire_record.file_size_bytes)
        return cls(
            wire_record=wire_record,
            transfer_state=transfer_state,
            total_chunk_count=resolved_total_chunks,
        )

    def to_dictionary(self) -> dict[str, object]:
        """Serialize this ClientFileCard for UI Bridge HTTP and SSE JSON payloads."""
        return {
            "file_id": self.file_id,
            "filename": self.filename,
            "file_size_bytes": self.file_size_bytes,
            "sender_username": self.sender_username,
            "scope": str(self.scope),
            "recipient_username": self.recipient_username,
            "sha256_hex_digest": self.sha256_hex_digest,
            "uploaded_at_iso": self.uploaded_at_iso,
            "stream_id": self.stream_id,
            "transfer_direction": (
                str(self.transfer_direction)
                if self.transfer_direction is not None
                else None
            ),
            "transfer_state": str(self.transfer_state),
            "transferred_bytes": self.transferred_bytes,
            "transferred_chunk_count": self.transferred_chunk_count,
            "total_chunk_count": self.total_chunk_count,
            "chunk_progress_label": (
                f"chunk {self.transferred_chunk_count} / {self.total_chunk_count}"
            ),
            "progress_percentage": round(self.progress_percentage, 1),
            "transfer_speed_megabytes_per_second": round(
                self.transfer_speed_megabytes_per_second,
                2,
            ),
            "is_sha256_verified": self.is_sha256_verified,
            "download_url": self.download_url,
        }


@dataclass(frozen=True)
class ClientChatMessage:
    """Client-side chat message composing a wire ChatMessageRecord with delivery_state."""

    wire_record: ChatMessageRecord
    delivery_state: MessageDeliveryState = MessageDeliveryState.DELIVERED

    @property
    def message_id(self) -> str:
        """Return the unique message identifier."""
        return self.wire_record.message_id

    @property
    def sender_username(self) -> str:
        """Return the authenticated sender's username."""
        return self.wire_record.sender_username

    @property
    def recipient_username(self) -> str | None:
        """Return the Direct Message recipient's username, or None for Global Room."""
        return self.wire_record.recipient_username

    @property
    def scope(self) -> ChatScope:
        """Return `global` or `direct` scope."""
        return self.wire_record.scope

    @property
    def body(self) -> str:
        """Return the message text body."""
        return self.wire_record.body

    @property
    def sent_at_iso(self) -> str:
        """Return the UTC ISO-8601 timestamp string."""
        return self.wire_record.sent_at_iso

    @classmethod
    def from_wire_record(
        cls,
        wire_record: ChatMessageRecord,
        *,
        delivery_state: MessageDeliveryState = MessageDeliveryState.DELIVERED,
    ) -> ClientChatMessage:
        """Construct a ClientChatMessage wrapping a validated wire ChatMessageRecord."""
        return cls(
            wire_record=wire_record,
            delivery_state=delivery_state,
        )

    def with_delivery_state(
        self,
        delivery_state: MessageDeliveryState,
    ) -> ClientChatMessage:
        """Return a copy of this ClientChatMessage with an updated delivery_state."""
        return replace(self, delivery_state=delivery_state)

    def to_dictionary(self) -> dict[str, object]:
        """Serialize this ClientChatMessage for UI Bridge HTTP and SSE JSON payloads."""
        return {
            "message_id": self.message_id,
            "sender_username": self.sender_username,
            "recipient_username": self.recipient_username,
            "scope": str(self.scope),
            "body": self.body,
            "sent_at_iso": self.sent_at_iso,
            "delivery_state": str(self.delivery_state),
        }


class ClientChatHistoryStore:
    """Deduplicating in-memory store for Global Room and Direct Message threads."""

    def __init__(self) -> None:
        """Initialize empty Global Room, Direct Message, and File Card collections."""
        self._global_room_messages: list[ClientChatMessage] = []
        self._direct_messages_by_username: dict[str, list[ClientChatMessage]] = {}
        self._known_message_ids: set[str] = set()
        self._ordered_file_cards: list[ClientFileCard] = []
        self._file_cards_by_id: dict[str, ClientFileCard] = {}

    def clear(self) -> None:
        """Clear all stored Global Room, Direct Message, and File Card history."""
        self._global_room_messages.clear()
        self._direct_messages_by_username.clear()
        self._known_message_ids.clear()
        self._ordered_file_cards.clear()
        self._file_cards_by_id.clear()

    @property
    def file_cards(self) -> tuple[ClientFileCard, ...]:
        """Return an immutable chronological snapshot of known File Cards."""
        return tuple(self._ordered_file_cards)

    @property
    def global_room_messages(self) -> tuple[ClientChatMessage, ...]:
        """Return an immutable snapshot of Global Room messages."""
        return tuple(self._global_room_messages)

    @property
    def direct_messages_by_username(self) -> dict[str, tuple[ClientChatMessage, ...]]:
        """Return an immutable snapshot of Direct Message threads keyed by other username."""
        return {
            other_username: tuple(thread_messages)
            for other_username, thread_messages in (
                self._direct_messages_by_username.items()
            )
            if thread_messages
        }

    def store_message(
        self,
        client_message: ClientChatMessage,
        *,
        local_username: str,
    ) -> bool:
        """Insert client_message if its message_id is new, returning True when added."""
        if client_message.message_id in self._known_message_ids:
            return False
        self._known_message_ids.add(client_message.message_id)
        if client_message.scope == ChatScope.GLOBAL:
            self._global_room_messages.append(client_message)
            return True

        other_username = (
            client_message.recipient_username
            if client_message.sender_username == local_username
            else client_message.sender_username
        )
        if other_username is None:
            return False
        user_thread = self._direct_messages_by_username.setdefault(other_username, [])
        user_thread.append(client_message)
        return True

    def lookup_message(self, message_id: str) -> ClientChatMessage | None:
        """Find a stored ClientChatMessage by message_id across Global and Direct threads."""
        for global_message in self._global_room_messages:
            if global_message.message_id == message_id:
                return global_message
        for thread_messages in self._direct_messages_by_username.values():
            for direct_message in thread_messages:
                if direct_message.message_id == message_id:
                    return direct_message
        return None

    def update_delivery_state(
        self,
        *,
        message_id: str,
        delivery_state: MessageDeliveryState,
    ) -> ClientChatMessage | None:
        """Replace a stored message's delivery_state in place and return the updated copy."""
        for message_index, global_message in enumerate(self._global_room_messages):
            if global_message.message_id == message_id:
                updated_message = global_message.with_delivery_state(delivery_state)
                self._global_room_messages[message_index] = updated_message
                return updated_message

        for thread_messages in self._direct_messages_by_username.values():
            for message_index, direct_message in enumerate(thread_messages):
                if direct_message.message_id == message_id:
                    updated_message = direct_message.with_delivery_state(delivery_state)
                    thread_messages[message_index] = updated_message
                    return updated_message
        return None

    def lookup_file_card(self, file_id: str) -> ClientFileCard | None:
        """Return the stored ClientFileCard for file_id, or None when unknown."""
        return self._file_cards_by_id.get(file_id)

    def upsert_file_card(self, incoming_card: ClientFileCard) -> ClientFileCard:
        """Insert or update a ClientFileCard by file_id while preserving verified download state."""
        existing_card = self._file_cards_by_id.get(incoming_card.file_id)
        if existing_card is None:
            self._ordered_file_cards.append(incoming_card)
            self._file_cards_by_id[incoming_card.file_id] = incoming_card
            return incoming_card

        merged_card = incoming_card
        if (
            existing_card.is_sha256_verified
            and incoming_card.transfer_state == FileTransferState.AVAILABLE
        ):
            merged_card = replace(
                incoming_card,
                transfer_direction=existing_card.transfer_direction,
                transfer_state=FileTransferState.VERIFIED,
                transferred_bytes=existing_card.transferred_bytes,
                transferred_chunk_count=existing_card.transferred_chunk_count,
                progress_percentage=100.0,
                transfer_speed_megabytes_per_second=(
                    existing_card.transfer_speed_megabytes_per_second
                ),
                is_sha256_verified=True,
                download_url=existing_card.download_url,
            )
        elif (
            existing_card.transfer_state == FileTransferState.UPLOADING
            and incoming_card.transfer_state == FileTransferState.AVAILABLE
        ):
            merged_card = replace(
                incoming_card,
                stream_id=existing_card.stream_id,
                transfer_direction=FileTransferDirection.UPLOAD,
                transfer_state=FileTransferState.AVAILABLE,
                transferred_bytes=incoming_card.file_size_bytes,
                transferred_chunk_count=incoming_card.total_chunk_count,
                progress_percentage=100.0,
                transfer_speed_megabytes_per_second=(
                    existing_card.transfer_speed_megabytes_per_second
                ),
            )

        self._file_cards_by_id[merged_card.file_id] = merged_card
        for card_index, listed_card in enumerate(self._ordered_file_cards):
            if listed_card.file_id == merged_card.file_id:
                self._ordered_file_cards[card_index] = merged_card
                break
        return merged_card

    def merge_history_sync_payload(
        self,
        payload_dictionary: dict[str, object],
        *,
        local_username: str,
    ) -> dict[str, object]:
        """Validate a HISTORY_SYNC payload, merge into local threads, and return SSE payload."""
        raw_global_messages = payload_dictionary.get("global_room_messages")
        raw_direct_messages = payload_dictionary.get("direct_messages")
        raw_file_cards = payload_dictionary.get("file_cards")
        if (
            not isinstance(raw_global_messages, list)
            or not isinstance(raw_direct_messages, dict)
            or not isinstance(raw_file_cards, list)
        ):
            raise ProtocolFrameError("Malformed HISTORY_SYNC payload structure.")

        parsed_global_messages: list[ClientChatMessage] = []
        for raw_entry in raw_global_messages:
            if not isinstance(raw_entry, dict):
                raise ProtocolFrameError("HISTORY_SYNC global entry must be an object.")
            try:
                wire_record = ChatMessageRecord.from_wire_dictionary(raw_entry)
            except DataPlanePacketError as record_error:
                raise ProtocolFrameError(str(record_error)) from record_error
            if wire_record.scope != ChatScope.GLOBAL:
                raise ProtocolFrameError("HISTORY_SYNC global entry had non-global scope.")
            parsed_global_messages.append(
                ClientChatMessage.from_wire_record(
                    wire_record,
                    delivery_state=MessageDeliveryState.DELIVERED,
                )
            )

        parsed_direct_by_username: dict[str, list[ClientChatMessage]] = {}
        for raw_other_username, raw_thread_list in raw_direct_messages.items():
            if not isinstance(raw_other_username, str) or not isinstance(
                raw_thread_list,
                list,
            ):
                raise ProtocolFrameError("Malformed HISTORY_SYNC direct_messages map.")
            try:
                validated_other_username = validate_username(raw_other_username)
            except ValueError as username_error:
                raise ProtocolFrameError(str(username_error)) from username_error

            thread_records: list[ClientChatMessage] = []
            for raw_direct_entry in raw_thread_list:
                if not isinstance(raw_direct_entry, dict):
                    raise ProtocolFrameError(
                        "HISTORY_SYNC direct entry must be an object."
                    )
                try:
                    direct_wire_record = ChatMessageRecord.from_wire_dictionary(
                        raw_direct_entry
                    )
                except DataPlanePacketError as direct_record_error:
                    raise ProtocolFrameError(
                        str(direct_record_error)
                    ) from direct_record_error
                if direct_wire_record.scope != ChatScope.DIRECT:
                    raise ProtocolFrameError(
                        "HISTORY_SYNC direct entry had non-direct scope."
                    )
                thread_records.append(
                    ClientChatMessage.from_wire_record(
                        direct_wire_record,
                        delivery_state=MessageDeliveryState.DELIVERED,
                    )
                )
            parsed_direct_by_username[validated_other_username] = thread_records

        parsed_file_cards: list[ClientFileCard] = []
        for raw_file_card_entry in raw_file_cards:
            if not isinstance(raw_file_card_entry, dict):
                raise ProtocolFrameError("HISTORY_SYNC file_cards entry must be an object.")
            wire_file_card = FileCardRecord.from_wire_dictionary(raw_file_card_entry)
            parsed_file_cards.append(ClientFileCard.from_wire_record(wire_file_card))

        existing_global_messages = list(self._global_room_messages)
        self._global_room_messages.clear()
        for historical_global_message in parsed_global_messages:
            self._known_message_ids.discard(historical_global_message.message_id)
            self.store_message(
                historical_global_message,
                local_username=local_username,
            )
        for live_global_message in existing_global_messages:
            if live_global_message.message_id not in {
                item.message_id for item in self._global_room_messages
            }:
                self._known_message_ids.discard(live_global_message.message_id)
                self.store_message(live_global_message, local_username=local_username)

        for other_username, historical_thread_messages in (
            parsed_direct_by_username.items()
        ):
            existing_thread_messages = list(
                self._direct_messages_by_username.get(other_username, [])
            )
            self._direct_messages_by_username[other_username] = []
            for historical_direct_message in historical_thread_messages:
                self._known_message_ids.discard(historical_direct_message.message_id)
                self.store_message(
                    historical_direct_message,
                    local_username=local_username,
                )
            recorded_thread_ids = {
                item.message_id
                for item in self._direct_messages_by_username.get(other_username, [])
            }
            for live_direct_message in existing_thread_messages:
                if live_direct_message.message_id not in recorded_thread_ids:
                    self._known_message_ids.discard(live_direct_message.message_id)
                    self.store_message(
                        live_direct_message,
                        local_username=local_username,
                    )

        existing_live_cards = list(self._ordered_file_cards)
        self._ordered_file_cards.clear()
        self._file_cards_by_id.clear()
        for historical_card in parsed_file_cards:
            self.upsert_file_card(historical_card)
        for live_card in existing_live_cards:
            self.upsert_file_card(live_card)

        return {
            "global_room_messages": [
                record.to_dictionary() for record in self._global_room_messages
            ],
            "direct_messages": {
                other_username: [record.to_dictionary() for record in thread_list]
                for other_username, thread_list in (
                    self._direct_messages_by_username.items()
                )
                if thread_list
            },
            "file_cards": [
                file_card.to_dictionary() for file_card in self._ordered_file_cards
            ],
        }
