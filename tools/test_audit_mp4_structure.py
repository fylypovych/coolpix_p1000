"""Synthetic box-parser controls, no camera or media data."""
import io
import struct
import unittest
from audit_mp4_structure import boxes

class BoxTests(unittest.TestCase):
    def test_minimal(self):
        data=struct.pack('>I4s',8,b'free')
        self.assertEqual(boxes(io.BytesIO(data),0,len(data))[0].size,8)

    def test_invalid_bounds(self):
        cases=[
            struct.pack('>I4s',100,b'free'),
            b'\0\0\0\x08',
            struct.pack('>I4sQ',1,b'free',15),
            struct.pack('>I4sI4s',16,b'moov',9,b'free'),
        ]
        for data in cases:
            with self.subTest(data=data):
                with self.assertRaises(ValueError):
                    boxes(io.BytesIO(data),0,len(data))

if __name__=='__main__':
    unittest.main()
