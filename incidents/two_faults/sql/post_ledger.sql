SELECT row_id, amount FROM journal WHERE load_date = CAST($run_date AS DATE)
