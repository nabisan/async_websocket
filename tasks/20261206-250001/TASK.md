# async_websocket v0.1.0

- STATUS: CLOSED
- PRIORITY: 90
- TAGS: release

Client and server, ws:// and wss://, strict RFC 6455.
Autobahn (M4, docker): sections 1-11, both roles: 296 OK, 2 NON-STRICT
(6.4.3, 6.4.4), 3 INFORMATIONAL (7.1.6, 7.13.1, 7.13.2), no failures.
Loopback, M4, back to back with async_ssl: 64 B round trip ws 29.1 us vs
tcp 27.3 us, wss 32.0 us vs tls 29.3 us; stream ws 3250 vs tcp 4349
MiB/s, wss 1011 vs tls 1194 MiB/s.
