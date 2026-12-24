SELECT contact_id, country, CASE WHEN country IS NULL THEN 0 ELSE 1 END AS known
FROM crm_contacts WHERE load_date = CAST($run_date AS DATE)
