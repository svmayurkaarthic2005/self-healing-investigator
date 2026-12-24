SELECT event_id, user_id FROM events WHERE event_date = CAST($run_date AS DATE)
