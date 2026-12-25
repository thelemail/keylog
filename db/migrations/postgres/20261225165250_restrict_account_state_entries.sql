-- +goose Up
ALTER TABLE entries ADD COLUMN restricted BOOLEAN NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE entries DROP COLUMN restricted;
