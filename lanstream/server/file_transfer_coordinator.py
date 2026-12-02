"""Server-side 1-to-1 UDP File Transfer coordinator for inbound `.part` uploads and outbound downloads."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

from lanstream.protocol import (
    DATA_PLANE_FLAG_FILE_METADATA,
    FIRST_CLIENT_FILE_TRANSFER_STREAM_ID,
    FIRST_SERVER_FILE_TRANSFER_STREAM_ID,
    MAXIMUM_DATA_PLANE_PAYLOAD_BYTES,
    ChatScope,
    ControlPlaneErrorCode,
    ControlPlaneMessageType,
    DataPlanePacketError,
    DataPlanePacketType,
    DownloadReadyRecord,
    FileCardRecord,
    FileTransferMetadata,
    STANDARD_CONTROL_PLANE_ERROR_MESSAGES,
    StreamFinRecord,
    StreamResetRecord,
    compute_total_chunk_count,
)
from lanstream.server.session_registry import ActiveSession
from lanstream.server.storage import ServerStorage
from lanstream.transport import (
    DataPlaneLinkClosedError,
    DeliveredFileStreamSegment,
    close_and_unlink_part_file_sync,
    flush_and_close_file_sync,
    open_part_file_for_write_sync,
    read_file_chunk_batch_sync,
    write_file_chunk_batch_sync,
)

OUTBOUND_MAX_IN_MEMORY_CHUNKS_COUNT: int = 512
DISK_CHUNK_BATCH_COUNT: int = 32

FileCardCommittedCallback = Callable[[FileCardRecord], Awaitable[None]]


@dataclass
class _ActiveInboundUploadState:
    """Per-Stream state for an in-flight Client -> Server upload."""

    source_session: ActiveSession
    stream_id: int
    segment_queue: asyncio.Queue[DeliveredFileStreamSegment | None]
    worker_task: asyncio.Task[None] | None = None
    temporary_part_file_path: Path | None = None


@dataclass
class _ActiveOutboundDownloadState:
    """Per-Stream state for an in-flight Server -> Client download."""

    recipient_session: ActiveSession
    stream_id: int
    worker_task: asyncio.Task[None]


class ServerFileTransferCoordinator:
    """Coordinates 1-to-1 Client->Server `.part` uploads and Server->Client downloads."""

    def __init__(
        self,
        *,
        server_storage: ServerStorage,
        on_file_card_committed: FileCardCommittedCallback,
    ) -> None:
        """Bind ServerStorage and the callback invoked when a verified upload commits."""
        self._server_storage: ServerStorage = server_storage
        self._on_file_card_committed: FileCardCommittedCallback = on_file_card_committed
        self._active_uploads: dict[tuple[int, int], _ActiveInboundUploadState] = {}
        self._completed_or_aborted_upload_streams: set[tuple[int, int]] = set()
        self._outbound_downloads_by_stream: dict[
            tuple[int, int],
            _ActiveOutboundDownloadState,
        ] = {}

    def handle_inbound_file_segment(
        self,
        source_session: ActiveSession,
        delivered_segment: DeliveredFileStreamSegment,
    ) -> None:
        """Accept an ordered segment on an even Client upload Stream (`>= 2`) without blocking."""
        stream_id = delivered_segment.stream_id
        if (
            stream_id < FIRST_CLIENT_FILE_TRANSFER_STREAM_ID
            or stream_id % 2 != 0
        ):
            return

        upload_key = (source_session.session_id, stream_id)
        if upload_key in self._completed_or_aborted_upload_streams:
            return

        upload_state = self._active_uploads.get(upload_key)
        if upload_state is None:
            if delivered_segment.sequence_number != 1:
                self._completed_or_aborted_upload_streams.add(upload_key)
                self._send_reset_quietly(source_session, stream_id, "missing_metadata")
                return
            segment_queue: asyncio.Queue[DeliveredFileStreamSegment | None] = (
                asyncio.Queue()
            )
            upload_state = _ActiveInboundUploadState(
                source_session=source_session,
                stream_id=stream_id,
                segment_queue=segment_queue,
            )
            self._active_uploads[upload_key] = upload_state
            upload_state.worker_task = asyncio.get_running_loop().create_task(
                self._run_inbound_upload_worker(upload_key, upload_state)
            )

        upload_state.segment_queue.put_nowait(delivered_segment)

    def handle_inbound_stream_reset(
        self,
        source_session: ActiveSession,
        stream_id: int,
        _reset_record: StreamResetRecord,
    ) -> None:
        """Abort an in-progress upload (`even >= 2`) or download (`odd >= 3`) upon STREAM_RESET."""
        stream_key = (source_session.session_id, stream_id)
        if stream_id >= FIRST_CLIENT_FILE_TRANSFER_STREAM_ID and stream_id % 2 == 0:
            self._completed_or_aborted_upload_streams.add(stream_key)
            upload_state = self._active_uploads.pop(stream_key, None)
            if upload_state is not None and upload_state.worker_task is not None:
                upload_state.worker_task.cancel()
            return

        if stream_id >= FIRST_SERVER_FILE_TRANSFER_STREAM_ID and stream_id % 2 == 1:
            download_state = self._outbound_downloads_by_stream.pop(
                stream_key,
                None,
            )
            if download_state is not None:
                download_state.worker_task.cancel()

    async def handle_download_request(
        self,
        *,
        event_loop: asyncio.AbstractEventLoop,
        requesting_session: ActiveSession,
        raw_file_id: object,
    ) -> None:
        """Validate `REQUEST_FILE_DOWNLOAD`, send `DOWNLOAD_READY`, and start odd-Stream UDP streaming."""
        if not isinstance(raw_file_id, str):
            await requesting_session.send_encrypted_frame(
                event_loop=event_loop,
                message_type=ControlPlaneMessageType.ERROR,
                payload_dictionary={
                    "error_code": str(ControlPlaneErrorCode.FILE_NOT_FOUND),
                    "message": STANDARD_CONTROL_PLANE_ERROR_MESSAGES[
                        ControlPlaneErrorCode.FILE_NOT_FOUND
                    ],
                },
            )
            return

        resolved_entry = self._server_storage.resolve_stored_file_for_user(
            file_id=raw_file_id,
            requesting_username=requesting_session.username,
        )
        if resolved_entry is None or requesting_session.data_plane_link is None:
            await requesting_session.send_encrypted_frame(
                event_loop=event_loop,
                message_type=ControlPlaneMessageType.ERROR,
                payload_dictionary={
                    "error_code": str(ControlPlaneErrorCode.FILE_NOT_FOUND),
                    "message": STANDARD_CONTROL_PLANE_ERROR_MESSAGES[
                        ControlPlaneErrorCode.FILE_NOT_FOUND
                    ],
                },
            )
            return

        file_card_record, stored_file_path = resolved_entry
        allocated_stream_id = requesting_session.allocate_outbound_download_stream_id()
        total_chunk_count = compute_total_chunk_count(file_card_record.file_size_bytes)

        download_ready = DownloadReadyRecord(
            file_id=file_card_record.file_id,
            stream_id=allocated_stream_id,
            filename=file_card_record.filename,
            file_size_bytes=file_card_record.file_size_bytes,
            total_chunk_count=total_chunk_count,
            sha256_hex_digest=file_card_record.sha256_hex_digest,
        )
        is_download_ready_sent = await requesting_session.send_encrypted_frame(
            event_loop=event_loop,
            message_type=ControlPlaneMessageType.DOWNLOAD_READY,
            payload_dictionary=download_ready.to_wire_dictionary(),
        )
        if not is_download_ready_sent:
            return

        stream_key = (requesting_session.session_id, allocated_stream_id)
        download_task = event_loop.create_task(
            self._stream_stored_file_to_session(
                recipient_session=requesting_session,
                stream_id=allocated_stream_id,
                file_card_record=file_card_record,
                stored_file_path=stored_file_path,
                total_chunk_count=total_chunk_count,
            )
        )
        self._outbound_downloads_by_stream[stream_key] = _ActiveOutboundDownloadState(
            recipient_session=requesting_session,
            stream_id=allocated_stream_id,
            worker_task=download_task,
        )
        download_task.add_done_callback(
            lambda _finished_task, tracked_key=stream_key: (
                self._outbound_downloads_by_stream.pop(tracked_key, None)
            )
        )

    async def abort_session_transfers(self, session_id: int) -> None:
        """Send STREAM_RESET and cancel all active uploads and downloads owned by session_id."""
        matching_upload_keys = [
            upload_key
            for upload_key in self._active_uploads
            if upload_key[0] == session_id
        ]
        tasks_to_await: list[asyncio.Task[None]] = []
        for upload_key in matching_upload_keys:
            self._completed_or_aborted_upload_streams.add(upload_key)
            upload_state = self._active_uploads.pop(upload_key, None)
            if upload_state is not None:
                self._send_reset_quietly(
                    upload_state.source_session,
                    upload_state.stream_id,
                    "session_disconnected",
                )
                if upload_state.worker_task is not None:
                    upload_state.worker_task.cancel()
                    tasks_to_await.append(upload_state.worker_task)

        matching_download_keys = [
            download_key
            for download_key in self._outbound_downloads_by_stream
            if download_key[0] == session_id
        ]
        for download_key in matching_download_keys:
            download_state = self._outbound_downloads_by_stream.pop(
                download_key,
                None,
            )
            if download_state is not None:
                self._send_reset_quietly(
                    download_state.recipient_session,
                    download_state.stream_id,
                    "session_disconnected",
                )
                download_state.worker_task.cancel()
                tasks_to_await.append(download_state.worker_task)

        if tasks_to_await:
            await asyncio.gather(*tasks_to_await, return_exceptions=True)

        self._completed_or_aborted_upload_streams = {
            recorded_key
            for recorded_key in self._completed_or_aborted_upload_streams
            if recorded_key[0] != session_id
        }

    async def stop_all(self) -> None:
        """Send STREAM_RESET, cancel, and clean up every active File Transfer on shutdown."""
        all_tasks: list[asyncio.Task[None]] = []
        for upload_state in self._active_uploads.values():
            self._send_reset_quietly(
                upload_state.source_session,
                upload_state.stream_id,
                "server_shutdown",
            )
            if upload_state.worker_task is not None:
                upload_state.worker_task.cancel()
                all_tasks.append(upload_state.worker_task)
        self._active_uploads.clear()

        for download_state in self._outbound_downloads_by_stream.values():
            self._send_reset_quietly(
                download_state.recipient_session,
                download_state.stream_id,
                "server_shutdown",
            )
            download_state.worker_task.cancel()
            all_tasks.append(download_state.worker_task)
        self._outbound_downloads_by_stream.clear()
        self._completed_or_aborted_upload_streams.clear()

        if all_tasks:
            await asyncio.gather(*all_tasks, return_exceptions=True)

    async def _run_inbound_upload_worker(
        self,
        upload_key: tuple[int, int],
        upload_state: _ActiveInboundUploadState,
    ) -> None:
        """Stream ordered upload chunks into a `.part` file, verify SHA-256 on `STREAM_FIN`, and commit."""
        output_file_handle: BinaryIO | None = None
        temporary_part_file_path: Path | None = None
        has_committed_successfully = False

        try:
            first_segment = await upload_state.segment_queue.get()
            if (
                first_segment is None
                or first_segment.sequence_number != 1
                or first_segment.packet_type != DataPlanePacketType.DATA
                or not first_segment.is_file_metadata
            ):
                self._send_reset_quietly(
                    upload_state.source_session,
                    upload_state.stream_id,
                    "invalid_metadata_segment",
                )
                return

            try:
                metadata = FileTransferMetadata.from_wire_json_bytes(
                    first_segment.payload_bytes
                )
            except DataPlanePacketError:
                self._send_reset_quietly(
                    upload_state.source_session,
                    upload_state.stream_id,
                    "malformed_file_metadata",
                )
                return

            if (
                metadata.scope == ChatScope.DIRECT
                and metadata.recipient_username == upload_state.source_session.username
            ):
                self._send_reset_quietly(
                    upload_state.source_session,
                    upload_state.stream_id,
                    "invalid_direct_recipient",
                )
                return

            temporary_part_file_path = (
                self._server_storage.create_temporary_part_file_path(
                    metadata.file_id,
                    session_id=upload_state.source_session.session_id,
                    stream_id=upload_state.stream_id,
                )
            )
            upload_state.temporary_part_file_path = temporary_part_file_path
            output_file_handle = await asyncio.to_thread(
                open_part_file_for_write_sync,
                temporary_part_file_path,
            )

            received_chunk_count = 0
            written_bytes_count = 0
            expected_fin_sequence_number = metadata.total_chunk_count + 2
            deferred_fin_segment: DeliveredFileStreamSegment | None = None

            while True:
                if deferred_fin_segment is not None:
                    next_segment: DeliveredFileStreamSegment | None = deferred_fin_segment
                    deferred_fin_segment = None
                else:
                    next_segment = await upload_state.segment_queue.get()
                if next_segment is None:
                    return

                if next_segment.is_stream_fin:
                    if next_segment.sequence_number != expected_fin_sequence_number:
                        self._send_reset_quietly(
                            upload_state.source_session,
                            upload_state.stream_id,
                            "unexpected_stream_fin_sequence",
                        )
                        return
                    try:
                        fin_record = StreamFinRecord.from_wire_json_bytes(
                            next_segment.payload_bytes
                        )
                    except DataPlanePacketError:
                        self._send_reset_quietly(
                            upload_state.source_session,
                            upload_state.stream_id,
                            "malformed_stream_fin",
                        )
                        return

                    if (
                        fin_record.file_id != metadata.file_id
                        or fin_record.sha256_hex_digest != metadata.sha256_hex_digest
                        or received_chunk_count != metadata.total_chunk_count
                        or written_bytes_count != metadata.file_size_bytes
                    ):
                        self._send_reset_quietly(
                            upload_state.source_session,
                            upload_state.stream_id,
                            "transfer_size_or_digest_mismatch",
                        )
                        return

                    await asyncio.to_thread(
                        flush_and_close_file_sync,
                        output_file_handle,
                    )
                    output_file_handle = None

                    committed_card = await self._server_storage.commit_uploaded_file(
                        temporary_part_file_path=temporary_part_file_path,
                        metadata=metadata,
                        sender_username=upload_state.source_session.username,
                    )
                    if committed_card is None:
                        self._send_reset_quietly(
                            upload_state.source_session,
                            upload_state.stream_id,
                            "sha256_mismatch",
                        )
                        return

                    has_committed_successfully = True
                    await self._on_file_card_committed(committed_card)
                    return

                if (
                    next_segment.packet_type != DataPlanePacketType.DATA
                    or next_segment.is_file_metadata
                    or received_chunk_count >= metadata.total_chunk_count
                ):
                    self._send_reset_quietly(
                        upload_state.source_session,
                        upload_state.stream_id,
                        "unexpected_data_chunk",
                    )
                    return

                chunk_batch: list[bytes] = [next_segment.payload_bytes]
                received_chunk_count += 1
                written_bytes_count += len(next_segment.payload_bytes)

                while (
                    len(chunk_batch) < DISK_CHUNK_BATCH_COUNT
                    and not upload_state.segment_queue.empty()
                ):
                    queued_item = upload_state.segment_queue.get_nowait()
                    if queued_item is None:
                        return
                    if queued_item.is_stream_fin:
                        deferred_fin_segment = queued_item
                        break
                    if (
                        queued_item.packet_type != DataPlanePacketType.DATA
                        or queued_item.is_file_metadata
                        or received_chunk_count >= metadata.total_chunk_count
                    ):
                        self._send_reset_quietly(
                            upload_state.source_session,
                            upload_state.stream_id,
                            "unexpected_data_chunk",
                        )
                        return
                    chunk_batch.append(queued_item.payload_bytes)
                    received_chunk_count += 1
                    written_bytes_count += len(queued_item.payload_bytes)

                if written_bytes_count > metadata.file_size_bytes:
                    self._send_reset_quietly(
                        upload_state.source_session,
                        upload_state.stream_id,
                        "declared_size_exceeded",
                    )
                    return

                if chunk_batch:
                    await asyncio.to_thread(
                        write_file_chunk_batch_sync,
                        output_file_handle,
                        chunk_batch,
                    )
        except asyncio.CancelledError:
            raise
        finally:
            self._completed_or_aborted_upload_streams.add(upload_key)
            self._active_uploads.pop(upload_key, None)
            if not has_committed_successfully:
                await asyncio.to_thread(
                    close_and_unlink_part_file_sync,
                    output_file_handle,
                    temporary_part_file_path,
                )

    async def _stream_stored_file_to_session(
        self,
        *,
        recipient_session: ActiveSession,
        stream_id: int,
        file_card_record: FileCardRecord,
        stored_file_path: Path,
        total_chunk_count: int,
    ) -> None:
        """Stream a stored file 1-to-1 (`Server -> Client`) in <=1,200B chunks without RAM buffering."""
        data_plane_link = recipient_session.data_plane_link
        if data_plane_link is None:
            return

        metadata_record = FileTransferMetadata(
            file_id=file_card_record.file_id,
            filename=file_card_record.filename,
            file_size_bytes=file_card_record.file_size_bytes,
            total_chunk_count=total_chunk_count,
            chunk_size_bytes=MAXIMUM_DATA_PLANE_PAYLOAD_BYTES,
            scope=file_card_record.scope,
            recipient_username=file_card_record.recipient_username,
            sha256_hex_digest=file_card_record.sha256_hex_digest,
        )
        fin_record = StreamFinRecord(
            file_id=file_card_record.file_id,
            sha256_hex_digest=file_card_record.sha256_hex_digest,
        )

        in_memory_semaphore = asyncio.Semaphore(OUTBOUND_MAX_IN_MEMORY_CHUNKS_COUNT)
        pending_futures: set[asyncio.Future[None]] = set()
        first_segment_error: BaseException | None = None
        input_file_handle: BinaryIO | None = None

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

        def _track_chunk_completion(completed_future: asyncio.Future[None]) -> None:
            nonlocal first_segment_error
            in_memory_semaphore.release()
            if completed_future.cancelled():
                return
            recorded_exception = completed_future.exception()
            if recorded_exception is not None:
                if first_segment_error is None:
                    first_segment_error = recorded_exception
                return
            pending_futures.discard(completed_future)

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
                input_file_handle = await asyncio.to_thread(
                    stored_file_path.open,
                    "rb",
                )
                while first_segment_error is None:
                    chunk_batch = await asyncio.to_thread(
                        read_file_chunk_batch_sync,
                        input_file_handle,
                        MAXIMUM_DATA_PLANE_PAYLOAD_BYTES,
                        DISK_CHUNK_BATCH_COUNT,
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
                        chunk_future.add_done_callback(_track_chunk_completion)

            if first_segment_error is not None:
                raise first_segment_error

            fin_future = data_plane_link.enqueue_stream_segment(
                stream_id=stream_id,
                packet_type=DataPlanePacketType.STREAM_FIN,
                payload_bytes=fin_record.to_wire_json_bytes(),
            )
            pending_futures.add(fin_future)
            fin_future.add_done_callback(_track_non_chunk_completion)

            if pending_futures:
                await asyncio.gather(*list(pending_futures))
        except asyncio.CancelledError:
            raise
        except (DataPlaneLinkClosedError, OSError):
            self._send_reset_quietly(
                recipient_session,
                stream_id,
                "server_download_interrupted",
            )
        finally:
            if input_file_handle is not None:
                await asyncio.to_thread(input_file_handle.close)

    @staticmethod
    def _send_reset_quietly(
        target_session: ActiveSession,
        stream_id: int,
        reason: str,
    ) -> None:
        """Send a `STREAM_RESET` packet on target_session's Data Plane link if still open."""
        if target_session.data_plane_link is None:
            return
        reset_payload = StreamResetRecord(reason=reason).to_wire_json_bytes()
        try:
            target_session.data_plane_link.send_stream_reset(
                stream_id=stream_id,
                reason_payload_bytes=reset_payload,
            )
        except (DataPlanePacketError, OSError):
            pass
