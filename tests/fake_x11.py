"""A pretend X11 server: enough to see what the popup sends, on no screen.
usage: fake_x11.py <socket> <cookie in hex>; prints one line per popup."""
import os, socket, struct, sys, time

path, cookie = sys.argv[1], bytes.fromhex(sys.argv[2])
server = socket.socket(socket.AF_UNIX)
server.bind(path)
server.listen()
print("listening", flush=True)

def read(c, n):
    data = b""
    while len(data) < n:
        part = c.recv(n - len(data))
        if not part:
            raise EOFError
        data += part
    return data

def pad(n):
    return (n + 3) // 4 * 4

def serve(c):
    order, major, minor, name_len, cookie_len = struct.unpack("<BxHHHHxx", read(c, 12))
    name = read(c, pad(name_len))[:name_len]
    given = read(c, pad(cookie_len))[:cookie_len]
    if (order, major, name, given) != (0x6c, 11, b"MIT-MAGIC-COOKIE-1", cookie):
        print("refused", flush=True)
        c.sendall(struct.pack("<BBHHH", 0, 0, 11, 0, 0))
        return
    vendor = b"fake!"
    visuals = struct.pack("<IBBHIIIxxxx", 77, 4, 8, 256, 0xff0000, 0xff00, 0xff)
    depths = struct.pack("<BxHxxxx", 24, 0) + struct.pack("<BxHxxxx", 32, 1) + visuals
    screen = struct.pack("<IIIIIHHHHHHIBBBB", 500, 1, 0, 0, 0, 3000, 1000, 1, 1, 1, 1, 7, 0, 0, 24, 2)
    setup = struct.pack("<IIIIHHBBBBBBBBxxxx", 1, 0x400000, 0x1fffff, 0, len(vendor), 65535, 1, 1, 0, 0, 32, 32, 8, 255)
    setup += vendor.ljust(pad(len(vendor)), b"\0") + struct.pack("<BBBxxxxx", 32, 32, 32) + screen + depths
    c.sendall(struct.pack("<BBHHH", 1, 0, 11, 0, len(setup) // 4) + setup)

    seq, ids, atoms, colors, frames = 0, {}, 100, set(), 0
    geometry, clicks, override, marked = None, True, 0, False
    def reply(data=0, head=b"", body=b""):
        # an event first, which has to be ignored
        c.sendall(struct.pack("<BBH", 34, 0, seq & 0xffff).ljust(32, b"\0"))
        c.sendall((struct.pack("<BBHI", 1, data, seq & 0xffff, len(body) // 4) + head).ljust(32, b"\0") + body)
    while True:
        op, data, units = struct.unpack("<BBH", read(c, 4))
        body = read(c, units * 4 - 4)
        seq += 1
        word = lambda i: struct.unpack_from("<I", body, i * 4)[0]
        if op == 98:
            n = struct.unpack_from("<H", body)[0]
            reply(0, struct.pack("<BB", 1, {b"SHAPE": 140, b"RANDR": 141}[body[4:4 + n]]))
        elif op == 16:
            atoms += 1
            reply(0, struct.pack("<I", atoms))
        elif op == 20:
            text = b"Other:\t1\nXft.dpi:\t192\n".ljust(24, b"\0")
            reply(8, struct.pack("<III", 31, 0, 23), text)
        elif op == 141 and data == 0:
            reply(0, struct.pack("<II", 1, 6))
        elif op == 141 and data == 42:
            first = struct.pack("<IBBHhhHHIII", 1, 0, 0, 1, 0, 0, 1000, 1000, 1, 1, 9)
            main = struct.pack("<IBBHhhHHIII", 2, 1, 0, 1, 1000, 40, 2000, 900, 1, 1, 9)
            reply(0, struct.pack("<II", 1, 2), first + main)
        elif op == 1:
            assert data == 32 and word(0) not in ids and word(1) == 500 and word(5) == 77
            ids[word(0)] = "window"
            geometry = struct.unpack_from("<hhHH", body, 8)
            assert word(6) == 0x220a and len(body) == 28 + 16
            override = word(9)
        elif op in (53, 55, 78):
            assert word(0) not in ids
            ids[word(0)] = op
        elif op == 140:
            assert data == 1 and body[:4] == bytes([0, 2, 0, 0]) and len(body) == 12
            clicks = False
        elif op == 72:
            w, h, x, y = struct.unpack_from("<HHhh", body, 8)
            assert data == 2 and body[17] == 32 and len(body) == 20 + w * h * 4
            assert 0 <= y and y + h <= geometry[3] and w == geometry[2]
            for a in range(20, len(body), 4 * 97): # a sample of the pixels
                b, g, r, _ = body[a:a + 4]
                if g > 180 and r < 100: colors.add("green")
                if r > 200 and g < 120: colors.add("red")
        elif op == 62:
            frames += 1
            if colors and not marked: # the tick or cross begins
                marked = True
                print("mark", time.monotonic_ns() // 1000000, flush=True)
        elif op == 43:
            reply()
        elif op == 4:
            assert override == 1 and frames > 10
            print("popup", *geometry, "clicks" if clicks else "no-clicks", *sorted(colors), flush=True)
            colors, frames, clicks, marked = set(), 0, True, False
        elif op in (54, 60, 79):
            ids.pop(word(0) if op != 4 else 0)
        if op == 79:
            ids.clear()
        assert op in (1, 4, 8, 16, 18, 20, 43, 53, 54, 55, 60, 62, 72, 78, 79, 98, 140, 141), op

while True:
    c, _ = server.accept()
    try:
        serve(c)
    except (EOFError, ConnectionError):
        pass
    c.close()
    print("closed", flush=True)
