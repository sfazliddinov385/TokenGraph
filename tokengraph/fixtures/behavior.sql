WITH single_event AS (
    SELECT CASE
        WHEN kind = 'device_code' AND unfamiliar THEN 'device_code'
        WHEN kind = 'grant' AND NOT approved AND list_has_any(scopes,
            ['Mail.ReadWrite','Files.Read.All','Sites.Read.All','User.Read.All']) THEN 'oauth_grant'
        WHEN kind = 'credential' AND NOT approved THEN 'app_credential'
    END AS rule, account, session, app, [id] AS evidence
    FROM activity WHERE success
), downloads AS (
    SELECT * FROM activity WHERE success AND kind = 'download'
), burst_ends AS (
    SELECT e.account, e.session, e.app, e.time, e.id, list(d.id ORDER BY d.time, d.id) AS evidence
    FROM downloads e JOIN downloads d USING (account, session, app)
    WHERE d.time BETWEEN e.time - INTERVAL '10 minutes' AND e.time
      AND (d.time < e.time OR d.id <= e.id)
    GROUP BY e.account, e.session, e.app, e.time, e.id
    HAVING count(DISTINCT d.resource) >= 5
), episodes AS (
    SELECT *, lag(time) OVER (PARTITION BY account, session, app ORDER BY time, id) AS previous
    FROM burst_ends
), bursts AS (
    SELECT * FROM episodes WHERE previous IS NULL OR time > previous + INTERVAL '10 minutes'
), linked AS (
    SELECT b.*, r.id AS refresh_id, row_number() OVER (
        PARTITION BY b.account, b.session, b.app, b.id ORDER BY r.time DESC, r.id) AS match_rank
    FROM bursts b JOIN activity r USING (account, session, app)
    WHERE r.success AND r.kind = 'refresh' AND r.unfamiliar AND r.first_party
      AND list_contains(r.scopes, 'offline_access')
      AND r.time BETWEEN b.time - INTERVAL '10 minutes' AND b.time
      AND (SELECT min(d.time) FROM downloads d WHERE list_contains(b.evidence, d.id)) >= r.time
)
SELECT rule, account, session, app, evidence FROM single_event WHERE rule IS NOT NULL
UNION ALL SELECT 'download_burst', account, session, app, evidence FROM bursts
UNION ALL SELECT 'first_party_refresh', account, session, app, list_prepend(refresh_id, evidence)
    FROM linked WHERE match_rank = 1
ORDER BY rule, account, session, app, evidence
