-- Same aggregation as service/mail/mailbox_get.go; hidden rows are not mailboxes.
WITH bin AS (SELECT id FROM mailboxes WHERE role IN ('trash', 'junk')),
unread AS (SELECT id, thread_id FROM emails WHERE seen = 0 AND draft = 0 AND orphaned_from = ''),
ut_all AS (SELECT DISTINCT thread_id FROM unread),
ut AS (SELECT DISTINCT u.thread_id FROM unread u
       WHERE EXISTS (SELECT 1 FROM memberships m WHERE m.email_id = u.id AND m.mailbox_id NOT IN (SELECT id FROM bin)))
SELECT ms.mailbox_id AS mailbox_id,
       COUNT(*) AS total_emails,
       SUM(CASE WHEN e.seen = 0 AND e.draft = 0 THEN 1 ELSE 0 END) AS unread_emails,
       COUNT(DISTINCT e.thread_id) AS total_threads,
       COUNT(DISTINCT CASE WHEN ms.mailbox_id IN (SELECT id FROM bin) THEN uta.thread_id ELSE ut.thread_id END) AS unread_threads
FROM memberships ms
JOIN mailboxes b ON b.id = ms.mailbox_id AND b.hidden = 0
JOIN emails e ON e.id = ms.email_id AND e.orphaned_from = ''
LEFT JOIN ut ON ut.thread_id = e.thread_id
LEFT JOIN ut_all uta ON uta.thread_id = e.thread_id
GROUP BY ms.mailbox_id
