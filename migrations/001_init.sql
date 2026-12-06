CREATE SCHEMA IF NOT EXISTS mod_smart_shield;

CREATE TABLE IF NOT EXISTS mod_smart_shield.alerts (
  id bigserial PRIMARY KEY,
  line_id bigint NOT NULL,
  username text NOT NULL DEFAULT '',
  rule text NOT NULL DEFAULT '',
  action text NOT NULL DEFAULT 'alert',
  ip text NOT NULL DEFAULT '',
  country text NOT NULL DEFAULT '',
  user_agent text NOT NULL DEFAULT '',
  detail text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS smart_shield_alerts_line_idx ON mod_smart_shield.alerts(line_id, created_at DESC);
CREATE INDEX IF NOT EXISTS smart_shield_alerts_time_idx ON mod_smart_shield.alerts(created_at DESC);

CREATE TABLE IF NOT EXISTS mod_smart_shield.whitelist (
  line_id bigint PRIMARY KEY,
  username text NOT NULL DEFAULT '',
  note text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now()
);
