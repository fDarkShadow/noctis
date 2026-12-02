#!/usr/bin/env python3
"""Split Gen's output into the four hex chunks the feed's build-upload script
concatenates around the OOB URL (stream head, class head, class tail, stream
tail). Usage: split.py payload.bin NoctisProbe.class"""
import sys

payload = open(sys.argv[1], "rb").read()
cls = open(sys.argv[2], "rb").read()
ph = b"@@NOCTIS_OOB_URL_PLACEHOLDER@@"
i = payload.index(cls)
assert payload.count(cls) == 1 and int.from_bytes(payload[i - 4:i], "big") == len(cls)
j = cls.index(ph)
assert cls.count(ph) == 1 and int.from_bytes(cls[j - 2:j], "big") == len(ph)
chunks = {
    "stream head (up to the class byte[] length)": payload[:i - 4],
    "class head (up to the URL CONSTANT_Utf8 length)": cls[:j - 2],
    "class tail": cls[j + len(ph):],
    "stream tail": payload[i + len(cls):],
}
print("fixed class bytes:", len(cls) - len(ph))
for name, data in chunks.items():
    print("//", name, len(data), "bytes")
    h = data.hex()
    for k in range(0, len(h), 96):
        print('body += "%s";' % h[k:k + 96])
