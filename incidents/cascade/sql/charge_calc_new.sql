SELECT shipment_id, weight_kg * 25.0 AS charge
FROM shipments
WHERE ship_date = CAST($run_date AS DATE)
