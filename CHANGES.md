## Release v0.1.0

- Initial release: client and server handshake, framing, fragmentation,
  ping/pong and the close handshake over async_unix and async_ssl.
- Every RFC 6455 MUST checked; Autobahn sections 1-11 OK, NON-STRICT or
  INFORMATIONAL for both roles.
- Masks from /dev/urandom, or seeded for reproducible wire bytes.
