# Changelog

## 0.3.2 - 2026-12-07

- Added `HttpEventSenderBuilder::build_with_client_builder` for callers that select their own reqwest TLS backend. Existing constructors keep their default transport.
