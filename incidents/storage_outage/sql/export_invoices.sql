SELECT row_id, amount FROM invoices WHERE load_date = CAST($run_date AS DATE)
