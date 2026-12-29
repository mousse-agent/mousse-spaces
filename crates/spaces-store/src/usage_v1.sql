-- Logical v1: fixed-width metadata plus UTF-8 text or exact signed CBOR bytes.
-- Reserve flag slots even in older files and a creator slot even when NULL.
-- One member row per person, independent of device and bot counts.
SELECT (SELECT count(*) FROM members WHERE active),
       (SELECT 26 + length(CAST(name AS BLOB)) FROM space)
     + (SELECT coalesce(sum(18 + length(CAST(display AS BLOB))),0) FROM members)
     + (SELECT 98 * count(*) FROM devices)
     + (SELECT coalesce(sum(114 + length(CAST(name AS BLOB))),0) FROM bots)
     + (SELECT coalesce(sum(33 + length(CAST(name AS BLOB))),0) FROM channels)
     + (SELECT 32 * count(*) FROM channel_members)
     + (SELECT 32 * count(*) FROM channel_bots)
     + (SELECT 137 * count(*) FROM receipts)
     + (SELECT 42 * count(*) FROM invites)
     + (SELECT coalesce(sum(98 + length(CAST(display AS BLOB))),0) FROM pending)
     + 81 * ?1
     + (SELECT coalesce(sum(169 + length(signed)),0) FROM messages)
     -- Bot annotations, mention rows, reply receipts, reactions and reaction
     -- versions (tables added lazily).
     + ?2
