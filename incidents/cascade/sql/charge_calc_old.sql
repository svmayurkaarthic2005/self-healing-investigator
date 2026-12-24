SELECT shipment_id, weight_kg * 2.50 AS charge
FROM shipments
WHERE ship_date = CAST($run_date AS DATE)
