-- One finding per external rule. When several grants or clicks qualify,
-- report the nearest preceding evidence, breaking timestamp ties by ID.
SELECT
    r.upn AS account,
    r.session_id,
    g.app_id,
    r.forward_to,
    c.id AS click_id,
    strftime(c.ts AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S.%fZ') AS click_time,
    g.id AS grant_id,
    strftime(g.ts AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S.%fZ') AS grant_time,
    r.id AS rule_id,
    strftime(r.ts AT TIME ZONE 'UTC', '%Y-%m-%dT%H:%M:%S.%fZ') AS rule_time
FROM inbox_rules r
JOIN grants g ON g.upn = r.upn AND g.session_id = r.session_id AND g.ts <= r.ts
JOIN clicks c ON c.upn = g.upn AND c.ts <= g.ts
WHERE c.verdict = 'phishing'
  -- Creating inbox rules through Microsoft Graph needs MailboxSettings.ReadWrite.
  AND list_has_any(g.scopes, ['Mail.ReadWrite', 'MailboxSettings.ReadWrite'])
  AND r.forward_to IS NOT NULL
  AND NOT list_contains(?::VARCHAR[], split_part(r.forward_to, '@', 2))
  AND r.ts <= c.ts + INTERVAL '30 minutes'
QUALIFY row_number() OVER (
    PARTITION BY r.id ORDER BY g.ts DESC, c.ts DESC, g.id, c.id
) = 1
ORDER BY r.ts, r.id
