SELECT row_id, amount FROM web_hits WHERE load_date = CAST($run_date AS DATE)
