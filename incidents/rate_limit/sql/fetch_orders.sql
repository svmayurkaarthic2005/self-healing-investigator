SELECT order_id, amount FROM partner_orders WHERE order_date = CAST($run_date AS DATE)
