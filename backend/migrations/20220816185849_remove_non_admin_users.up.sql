-- Add up migration script here
DELETE FROM password WHERE email = 'user@example.com' OR email = 'ruben@example.com';
