-- Recent Matches detail-page stories (Dec 2, 2026).
-- Adds one JSON column holding { story: [paragraphs], numbers: [[label, value]], did: [items] }.
-- NOT YET APPLIED: no D1 write access was available when the stories shipped.
-- The live stories currently render from a data map in the site worker
-- (src/index.js, RECENT_MATCH_STORIES, keyed by slug).
-- To finish the proper path, apply this file, then wire dealer-api
-- (serializeRecentMatch + adminUpdateRecentMatch allowlist) and add a
-- story field to the portal's Recent Matches tab (Dealerportal.html).
-- Apply with: wrangler d1 execute dealer-portal --remote --file=dealer-api/migrate-recent-matches-story.sql
ALTER TABLE recent_matches ADD COLUMN story_json TEXT;
