SELECT o.order_id, c.region, o.amount
FROM orders o
INNER JOIN customers c ON c.customer_id = o.customer_id
WHERE o.order_date = CAST($run_date AS DATE)
