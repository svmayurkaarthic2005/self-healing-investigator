SELECT row_id, amount FROM uploads WHERE load_date = CAST($run_date AS DATE)
