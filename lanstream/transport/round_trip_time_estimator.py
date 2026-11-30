"""RFC 6298 adaptive round-trip time and retransmission timeout estimator."""

from __future__ import annotations

INITIAL_RETRANSMISSION_TIMEOUT_SECONDS: float = 1.0
MINIMUM_RETRANSMISSION_TIMEOUT_SECONDS: float = 0.150
MAXIMUM_RETRANSMISSION_TIMEOUT_SECONDS: float = 2.000
CLOCK_GRANULARITY_SECONDS: float = 0.010

RFC6298_SMOOTHED_GAIN_ALPHA: float = 0.125
RFC6298_VARIATION_GAIN_BETA: float = 0.25
RFC6298_VARIATION_MULTIPLIER: float = 4.0
RFC6298_BACKOFF_FACTOR: float = 2.0


def _clamp_timeout_seconds(candidate_timeout_seconds: float) -> float:
    """Clamp retransmission timeout to the protocol range 150 ms .. 2,000 ms."""
    return min(
        MAXIMUM_RETRANSMISSION_TIMEOUT_SECONDS,
        max(MINIMUM_RETRANSMISSION_TIMEOUT_SECONDS, candidate_timeout_seconds),
    )


class AdaptiveRoundTripTimeEstimator:
    """Karn-compliant RFC 6298 estimator maintaining smoothed round-trip time and clamped timeout."""

    def __init__(
        self,
        *,
        initial_retransmission_timeout_seconds: float = INITIAL_RETRANSMISSION_TIMEOUT_SECONDS,
    ) -> None:
        """Initialize adaptive timeout state prior to the first unambiguous round-trip sample."""
        self._smoothed_round_trip_time_seconds: float | None = None
        self._round_trip_time_variation_seconds: float | None = None
        self._retransmission_timeout_seconds: float = _clamp_timeout_seconds(
            initial_retransmission_timeout_seconds
        )

    @property
    def smoothed_round_trip_time_seconds(self) -> float | None:
        """Return the current smoothed round-trip time in seconds, or None before sampling."""
        return self._smoothed_round_trip_time_seconds

    @property
    def round_trip_time_variation_seconds(self) -> float | None:
        """Return the current round-trip time variation in seconds, or None before sampling."""
        return self._round_trip_time_variation_seconds

    @property
    def retransmission_timeout_seconds(self) -> float:
        """Return the current clamped retransmission timeout in seconds."""
        return self._retransmission_timeout_seconds

    def record_round_trip_time_sample(
        self,
        measured_round_trip_time_seconds: float,
    ) -> float:
        """Update smoothed round-trip time, variation, and timeout from a non-retransmitted packet."""
        sanitized_sample_seconds = max(0.0, measured_round_trip_time_seconds)
        if (
            self._smoothed_round_trip_time_seconds is None
            or self._round_trip_time_variation_seconds is None
        ):
            self._smoothed_round_trip_time_seconds = sanitized_sample_seconds
            self._round_trip_time_variation_seconds = sanitized_sample_seconds / 2.0
        else:
            absolute_error_seconds = abs(
                self._smoothed_round_trip_time_seconds - sanitized_sample_seconds
            )
            self._round_trip_time_variation_seconds = (
                (1.0 - RFC6298_VARIATION_GAIN_BETA) * self._round_trip_time_variation_seconds
                + RFC6298_VARIATION_GAIN_BETA * absolute_error_seconds
            )
            self._smoothed_round_trip_time_seconds = (
                (1.0 - RFC6298_SMOOTHED_GAIN_ALPHA) * self._smoothed_round_trip_time_seconds
                + RFC6298_SMOOTHED_GAIN_ALPHA * sanitized_sample_seconds
            )

        computed_timeout_seconds = self._smoothed_round_trip_time_seconds + max(
            CLOCK_GRANULARITY_SECONDS,
            RFC6298_VARIATION_MULTIPLIER * self._round_trip_time_variation_seconds,
        )
        self._retransmission_timeout_seconds = _clamp_timeout_seconds(
            computed_timeout_seconds
        )
        return self._retransmission_timeout_seconds

    def apply_timeout_backoff(self) -> float:
        """Double the retransmission timeout upon timer expiration up to the 2,000 ms cap."""
        self._retransmission_timeout_seconds = _clamp_timeout_seconds(
            self._retransmission_timeout_seconds * RFC6298_BACKOFF_FACTOR
        )
        return self._retransmission_timeout_seconds
