SELECT click_id, duration_ms FROM clicks WHERE click_date = CAST($run_date AS DATE)
