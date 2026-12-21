-- Two databases, one Postgres: device key material and our read model
-- must never share a schema (see README "Store choice").
CREATE DATABASE wm_device;
CREATE DATABASE wm_messages;
