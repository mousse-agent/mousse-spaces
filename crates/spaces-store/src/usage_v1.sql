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
     -- What stands beside messages: annotations, contexts, who is asked, bots'
     -- receipts, reactions, changes with their words, and files.
     + (SELECT coalesce(sum(32 + length(signed)),0) FROM message_meta)
     + (SELECT coalesce(sum(16 + length(signed)),0) FROM message_contexts)
     + (SELECT 56 * count(*) FROM mentions)
     + (SELECT 48 * count(*) FROM message_questions)
     + (SELECT 80 * count(*) FROM bot_receipts)
     + (SELECT coalesce(sum(40 + length(CAST(emoji AS BLOB))),0) FROM reactions)
     + (SELECT coalesce(sum(73 + coalesce(length(signed),0) + coalesce(length(words),0)),0)
        FROM message_changes)
     + (SELECT coalesce(sum(271 + length(CAST(name AS BLOB))),0) FROM file_uploads)
     + (SELECT coalesce(sum(24 + length(bytes)),0) FROM file_chunks)
     + (SELECT coalesce(sum(16 + length(signed)),0) FROM message_files)
     + (SELECT coalesce(sum(80 + length(bytes)),0) FROM member_pictures)
