-- Daily route efficiency transformation model
SELECT
    route_date,
    hub_id,
    route_id,
    total_fuel_cost_usd,
    total_billable_miles,
    total_fuel_cost_usd / total_billable_miles AS cost_per_mile
FROM analytics_ops.shipments_hourly
WHERE route_date >= CURRENT_DATE() - 7;
