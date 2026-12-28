SELECT row_id, amount FROM carrier_events WHERE load_date = CAST($run_date AS DATE)
