# UTF-8 fail-fast inside a partly received frame

- STATUS: OPEN
- PRIORITY: 20
- TAGS:

Text is checked when a frame is complete (and per fragment). Autobahn
6.4.3 and 6.4.4 deliver one frame in pieces with invalid UTF-8 early and
score NON-STRICT. Checking the received prefix of an incomplete frame
would make them OK.
