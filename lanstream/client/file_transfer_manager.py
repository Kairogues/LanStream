"""Client-side 1-to-1 streaming UDP File Transfer uploader, downloader, and progress publisher."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
import time
from typing import BinaryIO
import uuid

from lanstream.client.chat_history_store import (
    ClientChatHistoryStore,
    ClientFileCard,
    FileTransferDirection,
    FileTransferState,
)
from lanstream.client.network_telemetry import ActiveFileTransferStreamSummary
from lanstream.protocol import (
    DATA_PLANE_FLAG_FILE_METADATA,
    FIRST_CLIENT_FILE_TRANSFER_STREAM_ID,
    FIRST_SERVER_FILE_TRANSFER_STREAM_ID,
    MAXIMUM_DATA_PLANE_PAYLOAD_BYTES,
    ChatScope,
    DataPlanePacketError,
    DataPlanePacketType,
    DownloadReadyRecord,
    FileCardRecord,
    FileTransferMetadata,
    StreamFinRecord,
    StreamResetRecord,
    compute_total_chunk_count,
    sanitize_transfer_filename,
    validate_file_identifier,
    validate_username,
)
from lanstream.transport import (
    DataPlaneLinkClosedError,
    DataPlaneSessionLink,
    DeliveredFileStreamSegment,
    close_and_unlink_part_file_sync,
    compute_streaming_file_size_and_sha256_sync,
    flush_and_close_file_sync,
    open_part_file_for_write_sync,
    read_file_chunk_batch_sync,
    verify_and_replace_part_file_sync,
    write_file_chunk_batch_sync,
)

CLIENT_MAX_IN_MEMORY_CHUNKS_COUNT: int = 512
CLIENT_DISK_BATCH_CHUNKS_COUNT: int = 32
PROGRESS_PUBLISH_MINIMUM_INTERVAL_SECONDS: float = 0.04
BYTES_PER_MEGABYTE: float = 1024.0 * 1024.0

ProgressEventCallback = Callable[[str, dict[str, object]], None]
ActiveStreamsChangedCallback = Callable[[], None]


@dataclass(frozen=True)
class CompletedFileDownload:
    """Verified local file path and updated ClientFileCard produced by an on-demand download."""

    file_card: ClientFileCard
    local_file_path: Path


def _suppress_unretrieved_future_exception(completed_future: asyncio.Future[object]) -> None:
    """Consume an exception on a background Future when no caller directly awaits it."""
    if not completed_future.cancelled():
        completed_future.exception()


def _format_utc_timestamp_iso() -> str:
    """Return the current UTC timestamp formatted as ISO-8601 `YYYY-MM-DDTHH:MM:SSZ`."""
    return datetime.now(tz=UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _select_download_destination_path_sync(
    *,
    download_directory: Path,
    sanitized_filename: str,
    file_id: str,
    existing_verified_path: Path | None,
) -> Path:
    """Choose a collision-safe target path inside download_directory for a verified download."""
    download_directory.mkdir(parents=True, exist_ok=True)
    preferred_path = download_directory / sanitized_filename
    if (
        existing_verified_path is not None
        and existing_verified_path == preferred_path
    ) or not preferred_path.exists():
        return preferred_path

    stem_text = Path(sanitized_filename).stem
    suffix_text = "".join(Path(sanitized_filename).suffixes)
    return download_directory / f"{stem_text}_{file_id[:8]}{suffix_text}"


def _verify_and_finalize_downloaded_part_file_sync(
    *,
    part_file_path: Path,
    download_directory: Path,
    sanitized_filename: str,
    file_id: str,
    expected_file_size_bytes: int,
    expected_sha256_hex_digest: str,
    existing_verified_path: Path | None,
) -> Path | None:
    """Verify `.part` size + streaming SHA-256 and atomically move into download_directory."""
    destination_path = _select_download_destination_path_sync(
        download_directory=download_directory,
        sanitized_filename=sanitized_filename,
        file_id=file_id,
        existing_verified_path=existing_verified_path,
    )
    is_verified = verify_and_replace_part_file_sync(
        part_file_path=part_file_path,
        destination_file_path=destination_path,
        expected_file_size_bytes=expected_file_size_bytes,
        expected_sha256_hex_digest=expected_sha256_hex_digest,
    )
    return destination_path if is_verified else None


def _compute_speed_megabytes_per_second(
    transferred_bytes: int,
    started_monotonic_seconds: float,
) -> float:
    """Compute cumulative transfer throughput in MB/s (`MiB/s`) since started_monotonic_seconds."""
    if transferred_bytes <= 0:
        return 0.0
    elapsed_seconds = max(time.perf_counter() - started_monotonic_seconds, 0.0005)
    return (transferred_bytes / BYTES_PER_MEGABYTE) / elapsed_seconds


@dataclass
class _PendingDownloadRequestState:
    """Correlates `REQUEST_FILE_DOWNLOAD`, `DOWNLOAD_READY`, and UDP `STREAM_FIN` completion."""

    file_id: str
    ready_future: asyncio.Future[ClientFileCard]
    completion_future: asyncio.Future[CompletedFileDownload]
    assigned_stream_id: int | None = None


@dataclass
class _ActiveInboundDownloadStreamState:
    """Per-Stream queue and background worker writing Server -> Client chunks to `.part`."""

    stream_id: int
    segment_queue: asyncio.Queue[DeliveredFileStreamSegment | None]
    worker_task: asyncio.Task[None] | None = None


class ClientFileTransferManager:
    """Manages Client upload Streams (`even >= 2`), download Streams (`odd >= 3`), and progress."""

    def __init__(
        self,
        *,
        history_store: ClientChatHistoryStore,
        publish_event: ProgressEventCallback,
        download_directory: Path,
        on_active_streams_changed: ActiveStreamsChangedCallback | None = None,
    ) -> None:
        """Bind history store, SSE event callback, and local verified download directory."""
        self._history_store: ClientChatHistoryStore = history_store
        self._publish_event: ProgressEventCallback = publish_event
        self._download_directory: Path = download_directory
        self._on_active_streams_changed: ActiveStreamsChangedCallback | None = (
            on_active_streams_changed
        )
        self._next_upload_stream_id: int = FIRST_CLIENT_FILE_TRANSFER_STREAM_ID
        self._background_transfer_tasks: set[asyncio.Task[None]] = set()
        self._active_upload_file_ids_by_stream: dict[int, str] = {}
        self._active_upload_tasks_by_stream: dict[int, asyncio.Task[None]] = {}
        self._upload_completion_futures: dict[str, asyncio.Future[ClientFileCard]] = {}
        self._awaiting_server_card_futures: dict[
            str,
            asyncio.Future[ClientFileCard],
        ] = {}
        self._pending_downloads_by_file_id: dict[str, _PendingDownloadRequestState] = {}
        self._active_awaiting_ready_file_id: str | None = None
        self._inbound_download_streams: dict[
            int,
            _ActiveInboundDownloadStreamState,
        ] = {}
        self._completed_or_aborted_download_streams: set[int] = set()
        self._verified_downloads_by_file_id: dict[str, tuple[str, Path]] = {}

    @property
    def download_directory(self) -> Path:
        """Return the configured local directory where verified downloads are saved."""
        return self._download_directory

    def _build_transfer_stream_summary(
        self,
        *,
        stream_id: int,
        file_id: str,
        transfer_direction: FileTransferDirection,
        fallback_transfer_state: FileTransferState,
    ) -> ActiveFileTransferStreamSummary:
        """Assemble an ActiveFileTransferStreamSummary using local File Card metadata when available."""
        file_card = self._history_store.lookup_file_card(file_id)
        return ActiveFileTransferStreamSummary(
            stream_id=stream_id,
            transfer_direction=str(transfer_direction),
            file_id=file_id,
            filename=(
                file_card.wire_record.filename if file_card is not None else file_id
            ),
            progress_percentage=(
                file_card.progress_percentage if file_card is not None else 0.0
            ),
            transfer_state=(
                str(file_card.transfer_state)
                if file_card is not None
                else str(fallback_transfer_state)
            ),
        )

    def active_transfer_stream_summaries(self) -> tuple[ActiveFileTransferStreamSummary, ...]:
        """Return sorted read-only summaries of every active upload or download File Transfer Stream."""
        summaries_by_stream_id: dict[int, ActiveFileTransferStreamSummary] = {}

        for upload_stream_id, upload_file_id in self._active_upload_file_ids_by_stream.items():
            summaries_by_stream_id[upload_stream_id] = self._build_transfer_stream_summary(
                stream_id=upload_stream_id,
                file_id=upload_file_id,
                transfer_direction=FileTransferDirection.UPLOAD,
                fallback_transfer_state=FileTransferState.UPLOADING,
            )

        for pending_download in self._pending_downloads_by_file_id.values():
            assigned_stream_id = pending_download.assigned_stream_id
            if (
                assigned_stream_id is None
                or assigned_stream_id in self._completed_or_aborted_download_streams
            ):
                continue
            summaries_by_stream_id[assigned_stream_id] = self._build_transfer_stream_summary(
                stream_id=assigned_stream_id,
                file_id=pending_download.file_id,
                transfer_direction=FileTransferDirection.DOWNLOAD,
                fallback_transfer_state=FileTransferState.DOWNLOADING,
            )

        for inbound_stream_id in self._inbound_download_streams:
            if inbound_stream_id in summaries_by_stream_id:
                continue
            summaries_by_stream_id[inbound_stream_id] = ActiveFileTransferStreamSummary(
                stream_id=inbound_stream_id,
                transfer_direction=str(FileTransferDirection.DOWNLOAD),
                file_id="",
                filename=f"Stream {inbound_stream_id} Download",
                progress_percentage=0.0,
                transfer_state=str(FileTransferState.DOWNLOADING),
            )

        return tuple(
            summaries_by_stream_id[stream_id]
            for stream_id in sorted(summaries_by_stream_id.keys())
        )

    def _notify_active_streams_changed(self) -> None:
        """Invoke the optional active-stream telemetry callback when File Transfer Streams change."""
        if self._on_active_streams_changed is not None:
            self._on_active_streams_changed()

    def get_verified_download_file(self, file_id: str) -> tuple[str, Path] | None:
        """Return `(filename, verified_file_path)` when file_id was downloaded and SHA-256 verified."""
        try:
            validated_file_id = validate_file_identifier(file_id)
        except ValueError:
            return None
        recorded_entry = self._verified_downloads_by_file_id.get(validated_file_id)
        if recorded_entry is None:
            return None
        display_filename, verified_path = recorded_entry
        if not verified_path.is_file():
            return None
        return display_filename, verified_path

    def reset_for_new_session(self) -> None:
        """Reset per-Session stream counters and retired-stream sets for a fresh Session."""
        self._next_upload_stream_id = FIRST_CLIENT_FILE_TRANSFER_STREAM_ID
        self._completed_or_aborted_download_streams.clear()
        self._active_upload_file_ids_by_stream.clear()
        self._active_upload_tasks_by_stream.clear()
        self._active_awaiting_ready_file_id = None

    async def stop_all_transfers(
        self,
        *,
        data_plane_link: DataPlaneSessionLink | None = None,
        should_mark_interrupted: bool = False,
    ) -> None:
        """Emit STREAM_RESET, cancel active upload/download tasks, delete `.part` files, and fail futures."""
        active_upload_streams = list(self._active_upload_file_ids_by_stream.items())
        active_download_stream_ids = list(self._inbound_download_streams.keys())
        if data_plane_link is not None:
            for upload_stream_id, _ in active_upload_streams:
                self._send_reset_quietly(
                    data_plane_link,
                    upload_stream_id,
                    "client_disconnected",
                )
            for download_stream_id in active_download_stream_ids:
                self._send_reset_quietly(
                    data_plane_link,
                    download_stream_id,
                    "client_disconnected",
                )

        all_tasks = list(self._background_transfer_tasks)
        for stream_state in self._inbound_download_streams.values():
            if stream_state.worker_task is not None:
                all_tasks.append(stream_state.worker_task)
        for transfer_task in all_tasks:
            transfer_task.cancel()
        if all_tasks:
            await asyncio.gather(*all_tasks, return_exceptions=True)

        self._background_transfer_tasks.clear()
        self._active_upload_file_ids_by_stream.clear()
        self._active_upload_tasks_by_stream.clear()
        self._inbound_download_streams.clear()
        self._completed_or_aborted_download_streams.clear()

        if should_mark_interrupted:
            for stored_card in self._history_store.file_cards:
                if stored_card.transfer_state in (
                    FileTransferState.UPLOADING,
                    FileTransferState.DOWNLOADING,
                ):
                    interrupted_card = self._history_store.upsert_file_card(
                        replace(
                            stored_card,
                            transfer_state=FileTransferState.INTERRUPTED,
                        )
                    )
                    self._publish_event(
                        "file_transfer_progress",
                        {"file_card": interrupted_card.to_dictionary()},
                    )
                    self._publish_event(
                        "file_card",
                        {"file_card": interrupted_card.to_dictionary()},
                    )

        interrupted_error = ConnectionError(
            "Session closed before File Transfer completed."
        )
        for pending_future in list(self._upload_completion_futures.values()):
            if not pending_future.done():
                pending_future.set_exception(interrupted_error)
        self._upload_completion_futures.clear()

        for server_card_future in list(self._awaiting_server_card_futures.values()):
            if not server_card_future.done():
                server_card_future.set_exception(interrupted_error)
        self._awaiting_server_card_futures.clear()

        for pending_download in list(self._pending_downloads_by_file_id.values()):
            if not pending_download.ready_future.done():
                pending_download.ready_future.set_exception(interrupted_error)
            if not pending_download.completion_future.done():
                pending_download.completion_future.set_exception(interrupted_error)
        self._pending_downloads_by_file_id.clear()
        self._active_awaiting_ready_file_id = None

    def notify_file_card_received(self, wire_record: FileCardRecord) -> ClientFileCard:
        """Merge an authoritative `FILE_CARD_NOTIFY` record and wake any upload waiter."""
        merged_card = self._history_store.upsert_file_card(
            ClientFileCard.from_wire_record(wire_record)
        )
        waiting_future = self._awaiting_server_card_futures.pop(
            merged_card.file_id,
            None,
        )
        if waiting_future is not None and not waiting_future.done():
            waiting_future.set_result(merged_card)
        self._publish_event("file_card", {"file_card": merged_card.to_dictionary()})
        return merged_card

    def prepare_download_request(
        self,
        file_id: str,
    ) -> tuple[str, asyncio.Future[ClientFileCard], asyncio.Future[CompletedFileDownload]]:
        """Register a pending `REQUEST_FILE_DOWNLOAD` prior to transmitting the Control Plane frame."""
        validated_file_id = validate_file_identifier(file_id)
        existing_pending = self._pending_downloads_by_file_id.get(validated_file_id)
        if existing_pending is not None:
            return (
                validated_file_id,
                existing_pending.ready_future,
                existing_pending.completion_future,
            )

        event_loop = asyncio.get_running_loop()
        ready_future: asyncio.Future[ClientFileCard] = event_loop.create_future()
        completion_future: asyncio.Future[CompletedFileDownload] = (
            event_loop.create_future()
        )
        ready_future.add_done_callback(_suppress_unretrieved_future_exception)
        completion_future.add_done_callback(_suppress_unretrieved_future_exception)
        self._pending_downloads_by_file_id[validated_file_id] = (
            _PendingDownloadRequestState(
                file_id=validated_file_id,
                ready_future=ready_future,
                completion_future=completion_future,
            )
        )
        self._active_awaiting_ready_file_id = validated_file_id
        return validated_file_id, ready_future, completion_future

    def notify_download_ready(
        self,
        download_ready_record: DownloadReadyRecord,
    ) -> ClientFileCard | None:
        """Handle `DOWNLOAD_READY` (`0x09`) by binding the odd `stream_id` and resolving ready_future."""
        pending_state = self._pending_downloads_by_file_id.get(
            download_ready_record.file_id
        )
        if self._active_awaiting_ready_file_id == download_ready_record.file_id:
            self._active_awaiting_ready_file_id = None

        if (
            download_ready_record.stream_id
            in self._completed_or_aborted_download_streams
            and (pending_state is None or not pending_state.completion_future.done())
        ):
            reset_error = ValueError(
                f"Download Stream {download_ready_record.stream_id} was already reset."
            )
            if pending_state is not None:
                self._pending_downloads_by_file_id.pop(
                    download_ready_record.file_id,
                    None,
                )
                if not pending_state.ready_future.done():
                    pending_state.ready_future.set_exception(reset_error)
                if not pending_state.completion_future.done():
                    pending_state.completion_future.set_exception(reset_error)
            existing_reset_card = self._history_store.lookup_file_card(
                download_ready_record.file_id
            )
            if existing_reset_card is not None:
                interrupted_card = self._history_store.upsert_file_card(
                    replace(
                        existing_reset_card,
                        stream_id=download_ready_record.stream_id,
                        transfer_state=FileTransferState.INTERRUPTED,
                    )
                )
                self._publish_event(
                    "file_transfer_progress",
                    {"file_card": interrupted_card.to_dictionary()},
                )
                return interrupted_card
            return None

        existing_card = self._history_store.lookup_file_card(
            download_ready_record.file_id
        )
        if existing_card is None:
            synthesized_wire_card = FileCardRecord(
                file_id=download_ready_record.file_id,
                filename=download_ready_record.filename,
                file_size_bytes=download_ready_record.file_size_bytes,
                sender_username="server",
                scope=ChatScope.GLOBAL,
                recipient_username=None,
                sha256_hex_digest=download_ready_record.sha256_hex_digest,
                uploaded_at_iso=_format_utc_timestamp_iso(),
            )
            existing_card = ClientFileCard.from_wire_record(synthesized_wire_card)

        if existing_card.transfer_state == FileTransferState.VERIFIED and (
            pending_state is None or pending_state.completion_future.done()
        ):
            updated_card = self._history_store.upsert_file_card(
                replace(existing_card, stream_id=download_ready_record.stream_id)
            )
        else:
            updated_card = self._history_store.upsert_file_card(
                replace(
                    existing_card,
                    stream_id=download_ready_record.stream_id,
                    transfer_direction=FileTransferDirection.DOWNLOAD,
                    transfer_state=(
                        FileTransferState.VERIFIED
                        if existing_card.transfer_state == FileTransferState.VERIFIED
                        else FileTransferState.DOWNLOADING
                    ),
                    total_chunk_count=download_ready_record.total_chunk_count,
                )
            )
            self._publish_event(
                "file_transfer_progress",
                {"file_card": updated_card.to_dictionary()},
            )

        if pending_state is not None:
            pending_state.assigned_stream_id = download_ready_record.stream_id
            if not pending_state.ready_future.done():
                pending_state.ready_future.set_result(updated_card)
        self._notify_active_streams_changed()
        return updated_card

    def fail_awaiting_download_request(self, control_plane_error: Exception) -> None:
        """Fail the active `REQUEST_FILE_DOWNLOAD` waiter when `ERROR(FILE_NOT_FOUND)` arrives."""
        target_file_id = self._active_awaiting_ready_file_id
        self._active_awaiting_ready_file_id = None
        if target_file_id is None:
            return
        pending_state = self._pending_downloads_by_file_id.pop(target_file_id, None)
        if pending_state is None:
            return
        if not pending_state.ready_future.done():
            pending_state.ready_future.set_exception(control_plane_error)
        if not pending_state.completion_future.done():
            pending_state.completion_future.set_exception(control_plane_error)

    def handle_inbound_file_segment(
        self,
        delivered_segment: DeliveredFileStreamSegment,
        data_plane_link: DataPlaneSessionLink,
    ) -> None:
        """Accept an ordered segment on an odd Server download Stream (`>= 3`) without blocking."""
        stream_id = delivered_segment.stream_id
        if (
            stream_id < FIRST_SERVER_FILE_TRANSFER_STREAM_ID
            or stream_id % 2 == 0
            or stream_id in self._completed_or_aborted_download_streams
        ):
            return

        stream_state = self._inbound_download_streams.get(stream_id)
        if stream_state is None:
            if delivered_segment.sequence_number != 1:
                self._completed_or_aborted_download_streams.add(stream_id)
                self._send_reset_quietly(data_plane_link, stream_id, "missing_metadata")
                return
            segment_queue: asyncio.Queue[DeliveredFileStreamSegment | None] = (
                asyncio.Queue()
            )
            stream_state = _ActiveInboundDownloadStreamState(
                stream_id=stream_id,
                segment_queue=segment_queue,
            )
            self._inbound_download_streams[stream_id] = stream_state
            stream_state.worker_task = asyncio.get_running_loop().create_task(
                self._run_inbound_download_worker(stream_state, data_plane_link)
            )
            self._notify_active_streams_changed()

        stream_state.segment_queue.put_nowait(delivered_segment)

    def handle_inbound_stream_reset(
        self,
        stream_id: int,
        reset_record: StreamResetRecord,
    ) -> None:
        """Abort an active upload (`even >= 2`) or download (`odd >= 3`) upon Server STREAM_RESET."""
        reset_error = ValueError(
            f"Server reset Stream {stream_id}: {reset_record.reason}"
        )
        if stream_id >= FIRST_CLIENT_FILE_TRANSFER_STREAM_ID and stream_id % 2 == 0:
            aborted_file_id = self._active_upload_file_ids_by_stream.pop(
                stream_id,
                None,
            )
            upload_task = self._active_upload_tasks_by_stream.pop(stream_id, None)
            if aborted_file_id is not None:
                server_card_future = self._awaiting_server_card_futures.pop(
                    aborted_file_id,
                    None,
                )
                if server_card_future is not None and not server_card_future.done():
                    server_card_future.set_exception(reset_error)
                upload_completion_future = self._upload_completion_futures.pop(
                    aborted_file_id,
                    None,
                )
                if (
                    upload_completion_future is not None
                    and not upload_completion_future.done()
                ):
                    upload_completion_future.set_exception(reset_error)
                existing_upload_card = self._history_store.lookup_file_card(
                    aborted_file_id
                )
                if existing_upload_card is not None:
                    interrupted_upload_card = self._history_store.upsert_file_card(
                        replace(
                            existing_upload_card,
                            transfer_state=FileTransferState.INTERRUPTED,
                        )
                    )
                    self._publish_event(
                        "file_transfer_progress",
                        {"file_card": interrupted_upload_card.to_dictionary()},
                    )
                    self._publish_event(
                        "file_card",
                        {"file_card": interrupted_upload_card.to_dictionary()},
                    )
            if upload_task is not None and not upload_task.done():
                upload_task.cancel()
            self._notify_active_streams_changed()
            return

        if stream_id >= FIRST_SERVER_FILE_TRANSFER_STREAM_ID and stream_id % 2 == 1:
            self._completed_or_aborted_download_streams.add(stream_id)
            stream_state = self._inbound_download_streams.pop(stream_id, None)
            if stream_state is not None and stream_state.worker_task is not None:
                stream_state.worker_task.cancel()

            for candidate_file_id, pending_download in list(
                self._pending_downloads_by_file_id.items()
            ):
                if pending_download.assigned_stream_id == stream_id:
                    self._pending_downloads_by_file_id.pop(candidate_file_id, None)
                    existing_download_card = self._history_store.lookup_file_card(
                        candidate_file_id
                    )
                    if existing_download_card is not None:
                        interrupted_download_card = (
                            self._history_store.upsert_file_card(
                                replace(
                                    existing_download_card,
                                    transfer_state=FileTransferState.INTERRUPTED,
                                )
                            )
                        )
                        self._publish_event(
                            "file_transfer_progress",
                            {"file_card": interrupted_download_card.to_dictionary()},
                        )
                    if not pending_download.ready_future.done():
                        pending_download.ready_future.set_exception(reset_error)
                    if not pending_download.completion_future.done():
                        pending_download.completion_future.set_exception(reset_error)
            self._notify_active_streams_changed()

    async def start_file_upload(
        self,
        *,
        source_file_path: Path,
        sender_username: str,
        data_plane_link: DataPlaneSessionLink,
        scope: ChatScope = ChatScope.GLOBAL,
        recipient_username: str | None = None,
        display_filename: str | None = None,
        should_delete_source_after_upload: bool = False,
    ) -> tuple[ClientFileCard, asyncio.Future[ClientFileCard]]:
        """Hash source_file_path on disk, allocate an even Stream, and start streaming upload."""
        resolved_filename = sanitize_transfer_filename(
            display_filename if display_filename is not None else source_file_path.name
        )
        validated_recipient: str | None = None
        if scope == ChatScope.DIRECT:
            if not isinstance(recipient_username, str):
                raise ValueError("Direct Message file upload requires a recipient username.")
            validated_recipient = validate_username(recipient_username.strip())
            if validated_recipient == sender_username:
                raise ValueError("Direct Message file uploads must target another User.")

        file_size_bytes, sha256_hex_digest = await asyncio.to_thread(
            compute_streaming_file_size_and_sha256_sync,
            source_file_path,
        )
        total_chunk_count = compute_total_chunk_count(file_size_bytes)
        allocated_stream_id = self._allocate_even_upload_stream_id()
        generated_file_id = str(uuid.uuid4())

        metadata_record = FileTransferMetadata(
            file_id=generated_file_id,
            filename=resolved_filename,
            file_size_bytes=file_size_bytes,
            total_chunk_count=total_chunk_count,
            chunk_size_bytes=MAXIMUM_DATA_PLANE_PAYLOAD_BYTES,
            scope=scope,
            recipient_username=validated_recipient,
            sha256_hex_digest=sha256_hex_digest,
        )
        initial_wire_card = FileCardRecord(
            file_id=generated_file_id,
            filename=resolved_filename,
            file_size_bytes=file_size_bytes,
            sender_username=sender_username,
            scope=scope,
            recipient_username=validated_recipient,
            sha256_hex_digest=sha256_hex_digest,
            uploaded_at_iso=_format_utc_timestamp_iso(),
        )
        initial_client_card = ClientFileCard(
            wire_record=initial_wire_card,
            stream_id=allocated_stream_id,
            transfer_direction=FileTransferDirection.UPLOAD,
            transfer_state=FileTransferState.UPLOADING,
            transferred_bytes=0,
            transferred_chunk_count=0,
            total_chunk_count=total_chunk_count,
            progress_percentage=0.0,
            transfer_speed_megabytes_per_second=0.0,
        )
        stored_initial_card = self._history_store.upsert_file_card(initial_client_card)
        self._publish_event(
            "file_card",
            {"file_card": stored_initial_card.to_dictionary()},
        )
        self._publish_event(
            "file_transfer_progress",
            {"file_card": stored_initial_card.to_dictionary()},
        )

        event_loop = asyncio.get_running_loop()
        server_card_future: asyncio.Future[ClientFileCard] = event_loop.create_future()
        completion_future: asyncio.Future[ClientFileCard] = event_loop.create_future()
        server_card_future.add_done_callback(_suppress_unretrieved_future_exception)
        completion_future.add_done_callback(_suppress_unretrieved_future_exception)
        self._awaiting_server_card_futures[generated_file_id] = server_card_future
        self._upload_completion_futures[generated_file_id] = completion_future
        self._active_upload_file_ids_by_stream[allocated_stream_id] = generated_file_id

        upload_task = event_loop.create_task(
            self._run_streaming_upload_task(
                source_file_path=source_file_path,
                data_plane_link=data_plane_link,
                stream_id=allocated_stream_id,
                metadata_record=metadata_record,
                initial_card=stored_initial_card,
                server_card_future=server_card_future,
                completion_future=completion_future,
                should_delete_source_after_upload=should_delete_source_after_upload,
            )
        )
        self._active_upload_tasks_by_stream[allocated_stream_id] = upload_task
        self._background_transfer_tasks.add(upload_task)
        upload_task.add_done_callback(self._background_transfer_tasks.discard)
        self._notify_active_streams_changed()
        return stored_initial_card, completion_future

    def _allocate_even_upload_stream_id(self) -> int:
        """Allocate the next monotonic even Stream ID (`2, 4, 6, ...`) for an upload."""
        allocated_stream_id = self._next_upload_stream_id
        self._next_upload_stream_id += 2
        return allocated_stream_id

    async def _run_inbound_download_worker(
        self,
        stream_state: _ActiveInboundDownloadStreamState,
        data_plane_link: DataPlaneSessionLink,
    ) -> None:
        """Write ordered Server download chunks into `.part`, verify SHA-256, and finalize."""
        output_file_handle: BinaryIO | None = None
        part_file_path: Path | None = None
        pending_download: _PendingDownloadRequestState | None = None
        has_verified_and_saved = False
        started_monotonic_seconds = time.perf_counter()
        last_published_monotonic_seconds = 0.0

        try:
            first_segment = await stream_state.segment_queue.get()
            if (
                first_segment is None
                or first_segment.sequence_number != 1
                or first_segment.packet_type != DataPlanePacketType.DATA
                or not first_segment.is_file_metadata
            ):
                self._send_reset_quietly(
                    data_plane_link,
                    stream_state.stream_id,
                    "invalid_download_metadata",
                )
                return

            try:
                metadata = FileTransferMetadata.from_wire_json_bytes(
                    first_segment.payload_bytes
                )
            except DataPlanePacketError:
                self._send_reset_quietly(
                    data_plane_link,
                    stream_state.stream_id,
                    "malformed_download_metadata",
                )
                return

            candidate_pending = self._pending_downloads_by_file_id.get(metadata.file_id)
            if candidate_pending is None or (
                candidate_pending.assigned_stream_id is not None
                and candidate_pending.assigned_stream_id != stream_state.stream_id
            ):
                # Reject unsolicited Server pushes or mismatched stream_ids.
                self._send_reset_quietly(
                    data_plane_link,
                    stream_state.stream_id,
                    "unrequested_or_mismatched_download_stream",
                )
                return
            pending_download = candidate_pending
            pending_download.assigned_stream_id = stream_state.stream_id

            part_file_path = (
                self._download_directory
                / f"{metadata.file_id}.t{stream_state.stream_id}.part"
            )
            output_file_handle = await asyncio.to_thread(
                open_part_file_for_write_sync,
                part_file_path,
            )

            received_chunk_count = 0
            written_bytes_count = 0
            total_chunk_count = metadata.total_chunk_count
            milestone_step_chunk_count = max(1, total_chunk_count // 20)
            expected_fin_sequence_number = total_chunk_count + 2
            deferred_fin_segment: DeliveredFileStreamSegment | None = None

            base_card = self._history_store.lookup_file_card(metadata.file_id)
            if base_card is not None:
                starting_card = self._history_store.upsert_file_card(
                    replace(
                        base_card,
                        stream_id=stream_state.stream_id,
                        transfer_direction=FileTransferDirection.DOWNLOAD,
                        transfer_state=FileTransferState.DOWNLOADING,
                        transferred_bytes=0,
                        transferred_chunk_count=0,
                        total_chunk_count=total_chunk_count,
                        progress_percentage=0.0,
                        transfer_speed_megabytes_per_second=0.0,
                        is_sha256_verified=False,
                        download_url=None,
                    )
                )
                self._publish_event(
                    "file_transfer_progress",
                    {"file_card": starting_card.to_dictionary()},
                )
                if not pending_download.ready_future.done():
                    pending_download.ready_future.set_result(starting_card)

            while True:
                if deferred_fin_segment is not None:
                    next_segment: DeliveredFileStreamSegment | None = deferred_fin_segment
                    deferred_fin_segment = None
                else:
                    next_segment = await stream_state.segment_queue.get()
                if next_segment is None:
                    return

                if next_segment.is_stream_fin:
                    if next_segment.sequence_number != expected_fin_sequence_number:
                        self._fail_download_with_reset(
                            data_plane_link=data_plane_link,
                            stream_id=stream_state.stream_id,
                            pending_download=pending_download,
                            reason="unexpected_stream_fin_sequence",
                        )
                        return
                    try:
                        fin_record = StreamFinRecord.from_wire_json_bytes(
                            next_segment.payload_bytes
                        )
                    except DataPlanePacketError:
                        self._fail_download_with_reset(
                            data_plane_link=data_plane_link,
                            stream_id=stream_state.stream_id,
                            pending_download=pending_download,
                            reason="malformed_stream_fin",
                        )
                        return

                    if (
                        fin_record.file_id != metadata.file_id
                        or fin_record.sha256_hex_digest != metadata.sha256_hex_digest
                        or received_chunk_count != total_chunk_count
                        or written_bytes_count != metadata.file_size_bytes
                    ):
                        self._fail_download_with_reset(
                            data_plane_link=data_plane_link,
                            stream_id=stream_state.stream_id,
                            pending_download=pending_download,
                            reason="download_size_or_digest_mismatch",
                        )
                        return

                    await asyncio.to_thread(
                        flush_and_close_file_sync,
                        output_file_handle,
                    )
                    output_file_handle = None

                    previous_verified = self._verified_downloads_by_file_id.get(
                        metadata.file_id
                    )
                    finalized_path = await asyncio.to_thread(
                        _verify_and_finalize_downloaded_part_file_sync,
                        part_file_path=part_file_path,
                        download_directory=self._download_directory,
                        sanitized_filename=metadata.filename,
                        file_id=metadata.file_id,
                        expected_file_size_bytes=metadata.file_size_bytes,
                        expected_sha256_hex_digest=metadata.sha256_hex_digest,
                        existing_verified_path=(
                            previous_verified[1] if previous_verified is not None else None
                        ),
                    )
                    if finalized_path is None:
                        self._fail_download_with_reset(
                            data_plane_link=data_plane_link,
                            stream_id=stream_state.stream_id,
                            pending_download=pending_download,
                            reason="sha256_mismatch",
                        )
                        return

                    has_verified_and_saved = True
                    self._verified_downloads_by_file_id[metadata.file_id] = (
                        metadata.filename,
                        finalized_path,
                    )
                    final_speed_megabytes_per_second = _compute_speed_megabytes_per_second(
                        metadata.file_size_bytes,
                        started_monotonic_seconds,
                    )
                    current_card = self._history_store.lookup_file_card(metadata.file_id)
                    if current_card is None:
                        current_card = ClientFileCard.from_wire_record(
                            FileCardRecord(
                                file_id=metadata.file_id,
                                filename=metadata.filename,
                                file_size_bytes=metadata.file_size_bytes,
                                sender_username="server",
                                scope=metadata.scope,
                                recipient_username=metadata.recipient_username,
                                sha256_hex_digest=metadata.sha256_hex_digest,
                                uploaded_at_iso=_format_utc_timestamp_iso(),
                            )
                        )
                    verified_card = self._history_store.upsert_file_card(
                        replace(
                            current_card,
                            stream_id=stream_state.stream_id,
                            transfer_direction=FileTransferDirection.DOWNLOAD,
                            transfer_state=FileTransferState.VERIFIED,
                            transferred_bytes=metadata.file_size_bytes,
                            transferred_chunk_count=total_chunk_count,
                            total_chunk_count=total_chunk_count,
                            progress_percentage=100.0,
                            transfer_speed_megabytes_per_second=final_speed_megabytes_per_second,
                            is_sha256_verified=True,
                            download_url=f"/api/downloads/{metadata.file_id}",
                        )
                    )
                    self._publish_event(
                        "file_transfer_progress",
                        {"file_card": verified_card.to_dictionary()},
                    )
                    self._publish_event(
                        "file_card",
                        {"file_card": verified_card.to_dictionary()},
                    )
                    self._pending_downloads_by_file_id.pop(metadata.file_id, None)
                    if not pending_download.ready_future.done():
                        pending_download.ready_future.set_result(verified_card)
                    if not pending_download.completion_future.done():
                        pending_download.completion_future.set_result(
                            CompletedFileDownload(
                                file_card=verified_card,
                                local_file_path=finalized_path,
                            )
                        )
                    return

                if (
                    next_segment.packet_type != DataPlanePacketType.DATA
                    or next_segment.is_file_metadata
                    or received_chunk_count >= total_chunk_count
                ):
                    self._fail_download_with_reset(
                        data_plane_link=data_plane_link,
                        stream_id=stream_state.stream_id,
                        pending_download=pending_download,
                        reason="unexpected_download_chunk",
                    )
                    return

                chunk_batch: list[bytes] = [next_segment.payload_bytes]
                received_chunk_count += 1
                written_bytes_count += len(next_segment.payload_bytes)
                has_hit_first_chunk = received_chunk_count == 1

                while (
                    len(chunk_batch) < CLIENT_DISK_BATCH_CHUNKS_COUNT
                    and not stream_state.segment_queue.empty()
                ):
                    queued_item = stream_state.segment_queue.get_nowait()
                    if queued_item is None:
                        return
                    if queued_item.is_stream_fin:
                        deferred_fin_segment = queued_item
                        break
                    if (
                        queued_item.packet_type != DataPlanePacketType.DATA
                        or queued_item.is_file_metadata
                        or received_chunk_count >= total_chunk_count
                    ):
                        self._fail_download_with_reset(
                            data_plane_link=data_plane_link,
                            stream_id=stream_state.stream_id,
                            pending_download=pending_download,
                            reason="unexpected_download_chunk",
                        )
                        return
                    chunk_batch.append(queued_item.payload_bytes)
                    received_chunk_count += 1
                    written_bytes_count += len(queued_item.payload_bytes)

                if written_bytes_count > metadata.file_size_bytes:
                    self._fail_download_with_reset(
                        data_plane_link=data_plane_link,
                        stream_id=stream_state.stream_id,
                        pending_download=pending_download,
                        reason="download_declared_size_exceeded",
                    )
                    return

                await asyncio.to_thread(
                    write_file_chunk_batch_sync,
                    output_file_handle,
                    chunk_batch,
                )

                current_monotonic_seconds = time.perf_counter()
                if (
                    has_hit_first_chunk
                    or received_chunk_count == total_chunk_count
                    or received_chunk_count % milestone_step_chunk_count == 0
                    or (current_monotonic_seconds - last_published_monotonic_seconds)
                    >= PROGRESS_PUBLISH_MINIMUM_INTERVAL_SECONDS
                ):
                    last_published_monotonic_seconds = current_monotonic_seconds
                    progress_card = self._history_store.lookup_file_card(metadata.file_id)
                    if progress_card is not None:
                        progress_percentage = (
                            (received_chunk_count / total_chunk_count) * 100.0
                            if total_chunk_count > 0
                            else 100.0
                        )
                        updated_progress_card = self._history_store.upsert_file_card(
                            replace(
                                progress_card,
                                stream_id=stream_state.stream_id,
                                transfer_direction=FileTransferDirection.DOWNLOAD,
                                transfer_state=FileTransferState.DOWNLOADING,
                                transferred_bytes=written_bytes_count,
                                transferred_chunk_count=received_chunk_count,
                                total_chunk_count=total_chunk_count,
                                progress_percentage=progress_percentage,
                                transfer_speed_megabytes_per_second=(
                                    _compute_speed_megabytes_per_second(
                                        written_bytes_count,
                                        started_monotonic_seconds,
                                    )
                                ),
                            )
                        )
                        self._publish_event(
                            "file_transfer_progress",
                            {"file_card": updated_progress_card.to_dictionary()},
                        )
        except asyncio.CancelledError:
            if pending_download is not None and not pending_download.completion_future.done():
                pending_download.completion_future.cancel()
            raise
        finally:
            self._completed_or_aborted_download_streams.add(stream_state.stream_id)
            self._inbound_download_streams.pop(stream_state.stream_id, None)
            self._notify_active_streams_changed()
            if not has_verified_and_saved:
                await asyncio.to_thread(
                    close_and_unlink_part_file_sync,
                    output_file_handle,
                    part_file_path,
                )
                if pending_download is not None:
                    self._pending_downloads_by_file_id.pop(
                        pending_download.file_id,
                        None,
                    )
                    interrupted_existing = self._history_store.lookup_file_card(
                        pending_download.file_id
                    )
                    if interrupted_existing is not None:
                        interrupted_card = self._history_store.upsert_file_card(
                            replace(
                                interrupted_existing,
                                transfer_state=FileTransferState.INTERRUPTED,
                            )
                        )
                        self._publish_event(
                            "file_transfer_progress",
                            {"file_card": interrupted_card.to_dictionary()},
                        )
                    if not pending_download.completion_future.done():
                        pending_download.completion_future.set_exception(
                            ValueError("File download interrupted or failed SHA-256 verification.")
                        )

    def _fail_download_with_reset(
        self,
        *,
        data_plane_link: DataPlaneSessionLink,
        stream_id: int,
        pending_download: _PendingDownloadRequestState,
        reason: str,
    ) -> None:
        """Emit STREAM_RESET and reject pending download futures."""
        self._send_reset_quietly(data_plane_link, stream_id, reason)
        failure_error = ValueError(f"Download failed: {reason}")
        if not pending_download.ready_future.done():
            pending_download.ready_future.set_exception(failure_error)
        if not pending_download.completion_future.done():
            pending_download.completion_future.set_exception(failure_error)

    async def _run_streaming_upload_task(
        self,
        *,
        source_file_path: Path,
        data_plane_link: DataPlaneSessionLink,
        stream_id: int,
        metadata_record: FileTransferMetadata,
        initial_card: ClientFileCard,
        server_card_future: asyncio.Future[ClientFileCard],
        completion_future: asyncio.Future[ClientFileCard],
        should_delete_source_after_upload: bool,
    ) -> None:
        """Stream `seq=1` metadata, bounded-window `1,200B` chunks, and `STREAM_FIN`."""
        input_file_handle: BinaryIO | None = None
        in_memory_semaphore = asyncio.Semaphore(CLIENT_MAX_IN_MEMORY_CHUNKS_COUNT)
        pending_futures: set[asyncio.Future[None]] = set()
        first_segment_error: BaseException | None = None
        started_monotonic_seconds = time.perf_counter()
        last_published_monotonic_seconds = 0.0
        acknowledged_chunk_count = 0
        acknowledged_bytes_count = 0
        total_chunk_count = metadata_record.total_chunk_count
        milestone_step_chunk_count = max(1, total_chunk_count // 20)

        def _track_non_chunk_completion(completed_future: asyncio.Future[None]) -> None:
            nonlocal first_segment_error
            if completed_future.cancelled():
                return
            recorded_exception = completed_future.exception()
            if recorded_exception is not None:
                if first_segment_error is None:
                    first_segment_error = recorded_exception
                return
            pending_futures.discard(completed_future)

        def _record_chunk_acknowledged(
            chunk_byte_length: int,
            completed_future: asyncio.Future[None],
        ) -> None:
            nonlocal acknowledged_chunk_count, acknowledged_bytes_count
            nonlocal last_published_monotonic_seconds, first_segment_error
            in_memory_semaphore.release()
            if completed_future.cancelled():
                return
            recorded_exception = completed_future.exception()
            if recorded_exception is not None:
                if first_segment_error is None:
                    first_segment_error = recorded_exception
                return
            pending_futures.discard(completed_future)

            acknowledged_chunk_count += 1
            acknowledged_bytes_count += chunk_byte_length
            current_monotonic_seconds = time.perf_counter()
            should_publish_progress = (
                acknowledged_chunk_count == 1
                or acknowledged_chunk_count == total_chunk_count
                or acknowledged_chunk_count % milestone_step_chunk_count == 0
                or (current_monotonic_seconds - last_published_monotonic_seconds)
                >= PROGRESS_PUBLISH_MINIMUM_INTERVAL_SECONDS
            )
            if not should_publish_progress:
                return

            last_published_monotonic_seconds = current_monotonic_seconds
            existing_card = self._history_store.lookup_file_card(metadata_record.file_id)
            if (
                existing_card is None
                or existing_card.transfer_state != FileTransferState.UPLOADING
            ):
                return
            progress_percentage = (
                (acknowledged_chunk_count / total_chunk_count) * 100.0
                if total_chunk_count > 0
                else 100.0
            )
            updated_card = self._history_store.upsert_file_card(
                replace(
                    existing_card,
                    transferred_bytes=acknowledged_bytes_count,
                    transferred_chunk_count=acknowledged_chunk_count,
                    progress_percentage=progress_percentage,
                    transfer_speed_megabytes_per_second=_compute_speed_megabytes_per_second(
                        acknowledged_bytes_count,
                        started_monotonic_seconds,
                    ),
                )
            )
            self._publish_event(
                "file_transfer_progress",
                {"file_card": updated_card.to_dictionary()},
            )

        try:
            metadata_future = data_plane_link.enqueue_stream_segment(
                stream_id=stream_id,
                packet_type=DataPlanePacketType.DATA,
                payload_bytes=metadata_record.to_wire_json_bytes(),
                base_flags=DATA_PLANE_FLAG_FILE_METADATA,
            )
            pending_futures.add(metadata_future)
            metadata_future.add_done_callback(_track_non_chunk_completion)

            if total_chunk_count > 0:
                input_file_handle = await asyncio.to_thread(source_file_path.open, "rb")
                while first_segment_error is None:
                    chunk_batch = await asyncio.to_thread(
                        read_file_chunk_batch_sync,
                        input_file_handle,
                        MAXIMUM_DATA_PLANE_PAYLOAD_BYTES,
                        CLIENT_DISK_BATCH_CHUNKS_COUNT,
                    )
                    if not chunk_batch:
                        break
                    for chunk_bytes in chunk_batch:
                        if first_segment_error is not None:
                            break
                        await in_memory_semaphore.acquire()
                        chunk_future = data_plane_link.enqueue_stream_segment(
                            stream_id=stream_id,
                            packet_type=DataPlanePacketType.DATA,
                            payload_bytes=chunk_bytes,
                        )
                        pending_futures.add(chunk_future)
                        chunk_length_bytes = len(chunk_bytes)
                        chunk_future.add_done_callback(
                            lambda finished_future, acknowledged_chunk_bytes=chunk_length_bytes: (
                                _record_chunk_acknowledged(
                                    acknowledged_chunk_bytes,
                                    finished_future,
                                )
                            )
                        )

            if first_segment_error is not None:
                raise first_segment_error

            fin_record = StreamFinRecord(
                file_id=metadata_record.file_id,
                sha256_hex_digest=metadata_record.sha256_hex_digest,
            )
            fin_future = data_plane_link.enqueue_stream_segment(
                stream_id=stream_id,
                packet_type=DataPlanePacketType.STREAM_FIN,
                payload_bytes=fin_record.to_wire_json_bytes(),
            )
            pending_futures.add(fin_future)
            fin_future.add_done_callback(_track_non_chunk_completion)

            if pending_futures:
                await asyncio.gather(*list(pending_futures))

            final_speed_megabytes_per_second = _compute_speed_megabytes_per_second(
                metadata_record.file_size_bytes,
                started_monotonic_seconds,
            )
            existing_before_notify = self._history_store.lookup_file_card(
                metadata_record.file_id
            )
            if (
                existing_before_notify is not None
                and existing_before_notify.transfer_state == FileTransferState.UPLOADING
            ):
                completed_progress_card = self._history_store.upsert_file_card(
                    replace(
                        existing_before_notify,
                        transferred_bytes=metadata_record.file_size_bytes,
                        transferred_chunk_count=total_chunk_count,
                        progress_percentage=100.0,
                        transfer_speed_megabytes_per_second=final_speed_megabytes_per_second,
                    )
                )
                self._publish_event(
                    "file_transfer_progress",
                    {"file_card": completed_progress_card.to_dictionary()},
                )

            final_card = await server_card_future
            if not completion_future.done():
                completion_future.set_result(final_card)
        except asyncio.CancelledError:
            if not completion_future.done():
                completion_future.cancel()
            raise
        except (
            DataPlaneLinkClosedError,
            DataPlanePacketError,
            ValueError,
            OSError,
        ) as upload_error:
            self._send_reset_quietly(
                data_plane_link,
                stream_id,
                "client_upload_interrupted",
            )
            existing_failed_card = (
                self._history_store.lookup_file_card(metadata_record.file_id)
                or initial_card
            )
            interrupted_card = self._history_store.upsert_file_card(
                replace(
                    existing_failed_card,
                    transfer_state=FileTransferState.INTERRUPTED,
                )
            )
            self._publish_event(
                "file_transfer_progress",
                {"file_card": interrupted_card.to_dictionary()},
            )
            if not completion_future.done():
                completion_future.set_exception(upload_error)
        finally:
            self._active_upload_file_ids_by_stream.pop(stream_id, None)
            self._active_upload_tasks_by_stream.pop(stream_id, None)
            self._upload_completion_futures.pop(metadata_record.file_id, None)
            self._awaiting_server_card_futures.pop(metadata_record.file_id, None)
            self._notify_active_streams_changed()
            if input_file_handle is not None:
                await asyncio.to_thread(input_file_handle.close)
            if should_delete_source_after_upload:
                await asyncio.to_thread(source_file_path.unlink, True)

    @staticmethod
    def _send_reset_quietly(
        data_plane_link: DataPlaneSessionLink,
        stream_id: int,
        reason: str,
    ) -> None:
        """Send a `STREAM_RESET` packet on data_plane_link while ignoring teardown errors."""
        try:
            data_plane_link.send_stream_reset(
                stream_id=stream_id,
                reason_payload_bytes=StreamResetRecord(reason=reason).to_wire_json_bytes(),
            )
        except (DataPlanePacketError, OSError):
            pass
