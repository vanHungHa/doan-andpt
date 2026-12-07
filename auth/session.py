"""
Authentication Session and Security Policy Manager.
Handles idle auto-lock timers, brute-force mitigation, exponential lockout,
and secure session revocation.
"""
from __future__ import annotations

import time
from typing import Optional, Tuple, Callable


class SessionManager:
    """
    Tracks application session state, idle inactivity, and failed attempts.
    """
    def __init__(
        self,
        auto_lock_timeout_seconds: int = 300,  # 5 minutes
        max_failed_attempts: int = 5,
        base_lockout_seconds: int = 5,  # 5s for testing
    ):
        self.auto_lock_timeout_sec = auto_lock_timeout_seconds
        self.max_failed_attempts = max_failed_attempts
        self.base_lockout_sec = base_lockout_seconds

        self._is_authenticated: bool = False
        self._current_user: Optional[str] = None
        self._last_activity_time: float = time.time()
        self._failed_attempts_count: int = 0
        self._lockout_until: float = 0.0
        self._lockout_multiplier: int = 1

        self._on_lock_callback: Optional[Callable[[], None]] = None

    @property
    def is_authenticated(self) -> bool:
        return self._is_authenticated

    @property
    def current_user(self) -> Optional[str]:
        return self._current_user

    def set_on_lock_callback(self, callback: Callable[[], None]) -> None:
        self._on_lock_callback = callback

    def record_activity(self) -> None:
        """Called on user interaction (mouse move, key press, click) to reset idle timer."""
        self._last_activity_time = time.time()

    def check_idle_timeout(self) -> bool:
        """
        Returns True if the session has exceeded idle auto-lock timeout.
        Automatically triggers lock if timed out.
        """
        if not self._is_authenticated:
            return False

        if time.time() - self._last_activity_time >= self.auto_lock_timeout_sec:
            self.lock_session(reason="IDLE_TIMEOUT")
            return True
        return False

    def is_locked_out(self) -> Tuple[bool, int]:
        """
        Returns (is_locked_out, remaining_seconds).
        """
        now = time.time()
        if now < self._lockout_until:
            return True, int(self._lockout_until - now) + 1
        return False, 0

    def record_failed_attempt(self) -> Tuple[bool, int]:
        """
        Records a failed facial or PIN attempt.
        Returns (triggered_lockout, lockout_duration_seconds).
        """
        self._failed_attempts_count += 1
        if self._failed_attempts_count >= self.max_failed_attempts:
            duration = self.base_lockout_sec * self._lockout_multiplier
            self._lockout_until = time.time() + duration
            # Increase multiplier for consecutive lockout triggers (capped at 16x)
            self._lockout_multiplier = min(16, self._lockout_multiplier * 2)
            self._failed_attempts_count = 0
            return True, duration
        return False, 0

    def record_successful_login(self, username: str) -> None:
        """Resets failed attempts and unlocks session."""
        self._is_authenticated = True
        self._current_user = username
        self._last_activity_time = time.time()
        self._failed_attempts_count = 0
        self._lockout_until = 0.0
        self._lockout_multiplier = 1

    def lock_session(self, reason: str = "MANUAL_LOCK") -> None:
        """Locks the active session and triggers cleanup callbacks."""
        self._is_authenticated = False
        self._current_user = None

        if self._on_lock_callback:
            try:
                self._on_lock_callback()
            except Exception:
                pass

