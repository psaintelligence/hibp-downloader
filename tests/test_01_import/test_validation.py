import gzip

from hibp_downloader.lib.filedata import is_valid_gzip, is_valid_identity, verify_binary_encoding

VALID_HIBP_PAYLOAD = b"00180800000000000000000000000000000:3\r\n00180800000000000000000000000000001:5\r\n"


def test_is_valid_gzip() -> None:
    # Valid gzip containing valid HIBP range data
    valid_data = gzip.compress(VALID_HIBP_PAYLOAD)
    assert is_valid_gzip(valid_data) is True

    # Invalid: valid gzip containing non-HIBP content (e.g. HTML error page or empty)
    assert is_valid_gzip(gzip.compress(b"<html>502 Bad Gateway</html>")) is False
    assert is_valid_gzip(gzip.compress(b"some test password range data")) is False
    assert is_valid_gzip(gzip.compress(b"")) is False

    # Invalid: empty
    assert is_valid_gzip(b"") is False

    # Invalid: too short
    assert is_valid_gzip(b"\x1f") is False

    # Invalid: wrong magic bytes
    assert is_valid_gzip(b"\x1f\x8c" + valid_data[2:]) is False

    # Invalid: correct magic but truncated/corrupt body
    assert is_valid_gzip(b"\x1f\x8b\x08\x00") is False


def test_is_valid_identity() -> None:
    # Valid identity data (plain text password list)
    valid_text = b"00180800000000000000000000000000:3\n00180800000000000000000000000001:5"
    assert is_valid_identity(valid_text) is True

    # Invalid: empty or whitespace only
    assert is_valid_identity(b"") is False
    assert is_valid_identity(b"\r\n\n") is False

    # Invalid: non-ASCII/UTF-8
    assert is_valid_identity(b"\xff\xfe\x00\x00") is False

    # Invalid: wrong format (no colon)
    assert is_valid_identity(b"001808000000000000000000000000003") is False

    # Invalid: wrong format (non-integer count)
    assert is_valid_identity(b"00180800000000000000000000000000:abc") is False

    # Invalid: wrong format (non-hex prefix/suffix)
    assert is_valid_identity(b"xyzxyzxyzxyzxyzxyzxyzxyzxyzxyzxyz:3") is False

    # Invalid: valid first line followed by corrupt line
    assert is_valid_identity(b"00180800000000000000000000000000:3\n<html>corrupt</html>") is False


def test_verify_binary_encoding() -> None:
    valid_gzip = gzip.compress(VALID_HIBP_PAYLOAD)
    valid_text = b"00180800000000000000000000000000:3"

    assert verify_binary_encoding(valid_gzip, "gzip") is True
    assert verify_binary_encoding(valid_gzip, "gz") is True
    assert verify_binary_encoding(b"corrupted", "gzip") is False

    assert verify_binary_encoding(valid_text, "identity") is True
    assert verify_binary_encoding(valid_text, None) is True
    assert verify_binary_encoding(b"corrupted", "identity") is False

    # Unknown encodings must NOT pass validation unconditionally
    assert verify_binary_encoding(b"anything", "deflate") is False
    assert verify_binary_encoding(valid_gzip, "br") is False
