Test-only certificates. Keys here protect nothing.

- `utctime.der`, `generalizedtime.der`: self-signed, expiring 2027-02-26 and 2054-04-15 (UTCTime vs GeneralizedTime encoding).
- `ca.pem`: test CA (its key was discarded).
- `server.pem`/`server.key`: localhost and 127.0.0.1, signed by the CA, valid until 2054.
- `expiring.pem`/`expiring.key`: the same, but issued for only 5 days on 2026-11-28, so it is inside any warning window until it expires; tests treat "expiring" and "expired" alike.
