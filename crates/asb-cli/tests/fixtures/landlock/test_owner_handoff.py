#!/usr/bin/env python3
"""Bounded format checks for the opt-in v6 owner handoff fixture."""
import struct
import unittest

from owner_handoff import frames, verify_capture


def capture():
    result = bytearray()
    sequence = 0

    def frame(kind, body):
        nonlocal sequence
        sequence += 1
        result.extend(struct.pack("<IHHIIQQ", 0x41534c4c, 6, kind, 32 + len(body), 0, sequence, sequence))
        result.extend(body)

    frame(1, struct.pack("<IIQQ", 42, 0, 123, 100))
    for hook in range(1, 34):
        frame(4, struct.pack("<HB5s", hook, 1, bytes(5)))
    for same in (0, 0, 1, 1):
        body = bytearray(96)
        struct.pack_into("<H", body, 0, 22)
        struct.pack_into("<I", body, 4, 42)
        struct.pack_into("<Q", body, 48, same)
        struct.pack_into("<Q", body, 80, 999)
        frame(2, body)
    frame(5, bytes(80))
    frame(3, struct.pack("<7Q", 0, 0, 0, 0, 0, 0, 1))
    return bytes(result)


class OwnerHandoffTest(unittest.TestCase):
    def test_valid_v6_capture(self):
        verify_capture(capture(), 42)

    def test_rejects_bad_identity_loss_and_framing(self):
        good = capture()
        with self.assertRaises(ValueError):
            verify_capture(good, 43)
        for invalid in (good[:-1], good + b"x", good[:4] + b"\x02\x00" + good[6:]):
            with self.assertRaises(ValueError):
                list(frames(invalid))
        lossy = bytearray(good)
        lossy[-56] = 1
        with self.assertRaises(ValueError):
            verify_capture(lossy, 42)


if __name__ == "__main__":
    unittest.main()
