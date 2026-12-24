# EWS replies

SOAP replies in the form Exchange Server 2019 sends, used by
`crates/integrations/tests/exchange_ews.rs`. They were written from Microsoft's
EWS reference, not captured from a server. Addresses and ids are made up.
`RECEIVED` in `find_item_*.xml` is replaced with a time by the tests.
