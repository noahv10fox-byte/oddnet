from oddnet.stream import reassemble


def test_reassemble_out_of_order():
    assert reassemble([(1005, b"world"), (1000, b"hello")]) == b"helloworld"


def test_reassemble_drops_retransmission():
    assert reassemble([(1000, b"hello "), (1000, b"hello "), (1006, b"world")]) == b"hello world"


def test_reassemble_stops_at_gap():
    assert reassemble([(1000, b"abc"), (1010, b"xyz")]) == b"abc"


def test_reassemble_empty():
    assert reassemble([]) == b""


def test_reassemble_sequence_wraparound():
    segments = [(0xFFFFFFFE, b"ab"), (0x00000000, b"cd")]
    assert reassemble(segments) == b"abcd"
