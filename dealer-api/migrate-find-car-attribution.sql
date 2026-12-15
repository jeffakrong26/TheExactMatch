-- Find My Car attribution: the optional "How did you hear about us?"
-- answer plus UTM tags from the page URL, saved with each lead.
-- dealer-api also adds these on first use, so a deploy never waits on
-- someone running this migration by hand.
ALTER TABLE find_car_leads ADD COLUMN heard_about TEXT;
ALTER TABLE find_car_leads ADD COLUMN utm_source TEXT;
ALTER TABLE find_car_leads ADD COLUMN utm_medium TEXT;
ALTER TABLE find_car_leads ADD COLUMN utm_campaign TEXT;
