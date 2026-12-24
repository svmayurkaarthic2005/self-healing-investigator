SELECT entry_id, amount FROM ledger WHERE entry_date = CAST($run_date AS DATE)
