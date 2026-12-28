SELECT row_id, amount FROM telemetry WHERE load_date = CAST($run_date AS DATE)
