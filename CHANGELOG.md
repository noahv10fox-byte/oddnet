## 0.24.2 (2026-12-17)

- Treat zlib errors from corrupt gzip streams as CaptureError.

## 0.24.1 (2026-12-17)

- Turn gzip read errors into CaptureError instead of propagating.

# Changelog

## 0.24.0 (2026-12-16)

- Harden IPv4/IPv6 fragment parsing: ignore non-final fragments whose payload
  is not a multiple of eight bytes, per RFC 791 / RFC 8200.
- Add regression tests `test_ipv4_fragment_with_bad_length_is_ignored` and
  `test_ipv6_fragment_with_bad_length_is_ignored`.

## 0.23.0 (2026-12-16)

- Harden IPv6 fragment parsing: ignore fragments whose reserved bits are set,
  per RFC 8200.
- Add regression test `test_ipv6_fragment_with_bad_reserved_bits_is_ignored`.

## 0.22.0 (2026-12-16)

- Harden IPv4 fragment parsing: ignore fragments whose offset is not a multiple
  of eight bytes, per RFC 791.
- Add regression test `test_ipv4_fragment_with_bad_offset_is_ignored`.

## 0.21.0 (2026-12-16)

- Previous round changes.
