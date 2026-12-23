SELECT user_id, count(*) AS events
FROM events_clean
GROUP BY user_id
