from oddnet.stream import Reassembly, reassemble, reassemble_ex


def test_reassemble_out_of_order():
    assert reassemble([(1005, b"world"), (1000, b"hello")]) == b"helloworld"


def test_reassemble_drops_retransmission():
    assert reassemble([(1000, b"hello "), (1000, b"hello "), (1006, b"world")]) == b"hello world"


def test_reassemble_stops_at_gap():
    assert reassemble([(1000, b"abc"), (1010, b"xyz")]) == b"abc"


def test_reassemble_empty():
    assert reassemble([]) == b""


def test_wraparound_with_syn_origin():
    info = reassemble_ex([(0xFFFFFFFE, b"ab"), (0x00000000, b"cd")], base_seq=0xFFFFFFFE)
    assert info.data == b"abcd"
    assert not info.incomplete


def test_gap_at_start_is_reported():
    info = reassemble_ex([(1010, b"xyz")], base_seq=1000)
    assert info.data == b""
    assert info.incomplete and info.reason == "gap-start"


def test_gap_in_middle_is_reported():
    info = reassemble_ex([(1000, b"abc"), (1010, b"xyz")], base_seq=1000)
    assert info.data == b"abc"
    assert info.incomplete and info.reason == "gap"
    assert info.lost_bytes == 10


def test_byte_limit_is_reported():
    info = reassemble_ex([(0, b"abcdef")], limit=4)
    assert info.data == b"abcd"
    assert info.incomplete and info.reason == "limit" and info.lost_bytes == 2


def test_changed_retransmission_sets_conflict_but_keeps_bytes():
    info = reassemble_ex([(1000, b"abc"), (1001, b"ZZ")])
    assert info.data == b"abc"
    assert info.conflict and not info.incomplete


def test_dropped_segments_are_reported():
    info = reassemble_ex([(0, b"abc")], dropped=2)
    assert info.data == b"abc" and info.incomplete and info.reason == "segments"


def test_empty_segments_is_not_incomplete():
    assert reassemble_ex([]) == Reassembly()
