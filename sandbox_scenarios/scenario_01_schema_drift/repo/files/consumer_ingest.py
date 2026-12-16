"""Consumer ingestion mapping for shipment_events."""

def transform_event(record: dict) -> dict:
    return {
        "tracking_id": record["tracking_id"],
        "hub_code": record["hub_code"],
        "weight_kg": float(record["package_weight_kg"]),
        "declared_value_usd": float(record["declared_value"]),
        "event_ts": record["event_ts"],
    }
