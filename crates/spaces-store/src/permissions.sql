-- Run once in the bootstrap or first permissions transaction. Legacy
-- invitations were issued exclusively under moderator authority.
ALTER TABLE space ADD COLUMN members_can_invite INTEGER NOT NULL DEFAULT 0
    CHECK(members_can_invite IN (0,1));
ALTER TABLE invites ADD COLUMN member_issued INTEGER NOT NULL DEFAULT 0
    CHECK(member_issued IN (0,1));

DROP VIEW live_invites;
CREATE VIEW live_invites AS
    SELECT i.* FROM invites i JOIN devices d ON d.id=i.issuer
    JOIN members m ON m.id=d.member_id
    WHERE NOT i.closed AND NOT d.revoked AND m.active AND (
        (NOT i.member_issued AND m.role IN ('owner','admin')) OR
        (i.member_issued AND (SELECT members_can_invite FROM space)=1)
    );
