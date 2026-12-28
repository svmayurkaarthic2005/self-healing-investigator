SELECT row_id, amount FROM parcel_scans WHERE load_date = CAST($run_date AS DATE)
