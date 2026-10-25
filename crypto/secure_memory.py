"""
Secure memory utilities for zeroing sensitive buffers in memory.
"""
import ctypes


def zero_memory(buf: bytearray | memoryview | bytes) -> None:
    """
    Overwrites the memory buffer with zeros.
    Note: Python strings (str) and bytes are immutable, so mutable bytearrays
    or ctypes buffers should be used for secrets when zeroing is needed.
    """
    if isinstance(buf, (bytearray, memoryview)):
        for i in range(len(buf)):
            buf[i] = 0
    elif isinstance(buf, bytes):
        # Best effort attempt via ctypes on internal buffer if accessible
        try:
            offset = ctypes.sizeof(ctypes.c_size_t) * 2  # object header offset
            ctypes.memset(id(buf) + offset, 0, len(buf))
        except Exception:
            pass


class SecureBuffer:
    """
    Context manager holding a mutable bytearray that is automatically
    zeroed upon exit or destruction.
    """
    def __init__(self, data: bytes | bytearray):
        self._data = bytearray(data)

    @property
    def data(self) -> bytearray:
        return self._data

    def wipe(self) -> None:
        if self._data:
            zero_memory(self._data)
            self._data = bytearray()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.wipe()

    def __del__(self):
        self.wipe()

