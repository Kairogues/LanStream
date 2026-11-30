"""Simplified RFC 8312 CUBIC congestion control per Client-Server UDP Data Plane link."""

from __future__ import annotations

import math

INITIAL_CONGESTION_WINDOW_PACKETS: float = 10.0
MINIMUM_CONGESTION_WINDOW_PACKETS: float = 2.0
MAXIMUM_CONGESTION_WINDOW_PACKETS: float = 256.0
INITIAL_SLOW_START_THRESHOLD_PACKETS: float = MAXIMUM_CONGESTION_WINDOW_PACKETS

CUBIC_MULTIPLICATIVE_DECREASE_BETA: float = 0.7
CUBIC_SCALING_CONSTANT_C: float = 0.4
MINIMUM_SMOOTHED_ROUND_TRIP_TIME_SECONDS: float = 0.001
FALLBACK_SMOOTHED_ROUND_TRIP_TIME_SECONDS: float = 0.100


class CubicCongestionController:
    """Per-link simplified RFC 8312 CUBIC congestion window controller (docs/PROTOCOL.md §4.7)."""

    def __init__(
        self,
        *,
        initial_congestion_window_packets: float = INITIAL_CONGESTION_WINDOW_PACKETS,
        minimum_congestion_window_packets: float = MINIMUM_CONGESTION_WINDOW_PACKETS,
        maximum_congestion_window_packets: float = MAXIMUM_CONGESTION_WINDOW_PACKETS,
        initial_slow_start_threshold_packets: float = INITIAL_SLOW_START_THRESHOLD_PACKETS,
    ) -> None:
        """Initialize CUBIC state with initial window=10, min=2, max=256, and beta=0.7."""
        self._minimum_congestion_window_packets: float = minimum_congestion_window_packets
        self._maximum_congestion_window_packets: float = maximum_congestion_window_packets
        self._congestion_window_packets: float = min(
            maximum_congestion_window_packets,
            max(minimum_congestion_window_packets, initial_congestion_window_packets),
        )
        self._slow_start_threshold_packets: float = initial_slow_start_threshold_packets
        self._origin_maximum_window_packets: float = 0.0
        self._epoch_start_monotonic_seconds: float | None = None
        self._recovery_high_water_transmission_order: int = 0

    @property
    def congestion_window_packets(self) -> float:
        """Return the floating-point CUBIC congestion window in packets."""
        return self._congestion_window_packets

    @property
    def available_window_packet_count(self) -> int:
        """Return the integer number of packets permitted in flight simultaneously."""
        return max(
            int(self._minimum_congestion_window_packets),
            int(self._congestion_window_packets),
        )

    @property
    def slow_start_threshold_packets(self) -> float:
        """Return the current slow-start threshold (`ssthresh`) in packets."""
        return self._slow_start_threshold_packets

    @property
    def origin_maximum_window_packets(self) -> float:
        """Return W_max recorded at the start of the most recent loss recovery."""
        return self._origin_maximum_window_packets

    def on_packets_acknowledged(
        self,
        *,
        newly_acknowledged_packet_count: int,
        current_monotonic_seconds: float,
        smoothed_round_trip_time_seconds: float | None,
    ) -> float:
        """Advance congestion window via Slow Start or CUBIC + Reno-friendly Congestion Avoidance."""
        if newly_acknowledged_packet_count <= 0:
            return self._congestion_window_packets

        effective_smoothed_round_trip_time_seconds = max(
            MINIMUM_SMOOTHED_ROUND_TRIP_TIME_SECONDS,
            (
                smoothed_round_trip_time_seconds
                if smoothed_round_trip_time_seconds is not None
                else FALLBACK_SMOOTHED_ROUND_TRIP_TIME_SECONDS
            ),
        )

        for _ in range(newly_acknowledged_packet_count):
            if self._congestion_window_packets < self._slow_start_threshold_packets:
                self._congestion_window_packets = min(
                    self._maximum_congestion_window_packets,
                    self._congestion_window_packets + 1.0,
                )
                continue

            if self._epoch_start_monotonic_seconds is None:
                self._epoch_start_monotonic_seconds = current_monotonic_seconds
                if self._origin_maximum_window_packets <= 0.0:
                    self._origin_maximum_window_packets = self._congestion_window_packets

            elapsed_epoch_seconds = max(
                0.0,
                current_monotonic_seconds - self._epoch_start_monotonic_seconds,
            )
            cubic_zero_point_seconds = math.cbrt(
                self._origin_maximum_window_packets
                * (1.0 - CUBIC_MULTIPLICATIVE_DECREASE_BETA)
                / CUBIC_SCALING_CONSTANT_C
            )
            cubic_target_packets = (
                CUBIC_SCALING_CONSTANT_C
                * ((elapsed_epoch_seconds - cubic_zero_point_seconds) ** 3)
                + self._origin_maximum_window_packets
            )
            reno_friendly_floor_packets = (
                self._origin_maximum_window_packets * CUBIC_MULTIPLICATIVE_DECREASE_BETA
                + (
                    3.0
                    * (1.0 - CUBIC_MULTIPLICATIVE_DECREASE_BETA)
                    / (1.0 + CUBIC_MULTIPLICATIVE_DECREASE_BETA)
                )
                * (elapsed_epoch_seconds / effective_smoothed_round_trip_time_seconds)
            )
            candidate_window_packets = max(
                self._congestion_window_packets,
                cubic_target_packets,
                reno_friendly_floor_packets,
            )
            self._congestion_window_packets = min(
                self._maximum_congestion_window_packets,
                max(self._minimum_congestion_window_packets, candidate_window_packets),
            )

        return self._congestion_window_packets

    def on_packet_loss(
        self,
        *,
        lost_packet_transmission_order: int,
        highest_link_transmission_order: int,
        current_monotonic_seconds: float,
    ) -> bool:
        """Apply multiplicative decrease (beta = 0.7) at most once per congestion epoch."""
        # Packets transmitted before or at recovery_high_water_transmission_order belong
        # to an already-penalized flight, avoiding multiple reductions in one loss burst.
        if lost_packet_transmission_order <= self._recovery_high_water_transmission_order:
            return False

        self._origin_maximum_window_packets = self._congestion_window_packets
        self._slow_start_threshold_packets = max(
            self._minimum_congestion_window_packets,
            self._congestion_window_packets * CUBIC_MULTIPLICATIVE_DECREASE_BETA,
        )
        self._congestion_window_packets = self._slow_start_threshold_packets
        self._epoch_start_monotonic_seconds = current_monotonic_seconds
        self._recovery_high_water_transmission_order = highest_link_transmission_order
        return True
