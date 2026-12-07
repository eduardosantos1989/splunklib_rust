# Changelog

## 0.3.3 - 2026-12-07

- Raised the dependency minimums for reqwest, Tokio, serde_json, walkdir, thiserror, flate2, url, bytes, arc-swap, UUID, crossbeam-channel and rand. The sender API and default TLS backend are unchanged.
- Documented Git installation and how to select rustls for TLS 1.3 with TLS 1.2 fallback.

## 0.3.2 - 2026-12-07

- Added `HttpEventSenderBuilder::build_with_client_builder` for callers that select their own reqwest TLS backend. Existing constructors keep their default transport.
