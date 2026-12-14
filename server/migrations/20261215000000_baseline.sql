-- The schema GORM AutoMigrate creates for gateway.sqlite, statement for statement, so
-- this is a no-op on a database the Go gateway created and SQLite stores the same SQL
-- text in sqlite_master either way.

CREATE TABLE IF NOT EXISTS `admin_sessions` (`id` integer PRIMARY KEY AUTOINCREMENT,`token_hash` text NOT NULL,`user_id` integer NOT NULL,`ip` text,`user_agent` text,`created_at` datetime,`last_seen_at` datetime NOT NULL,`expires_at` datetime NOT NULL);
CREATE TABLE IF NOT EXISTS `app_passwords` (`id` integer PRIMARY KEY AUTOINCREMENT,`public_id` text NOT NULL,`user_id` integer NOT NULL,`name` text NOT NULL,`prefix` text NOT NULL,`hash` text NOT NULL,`last_used_at` datetime,`last_used_ip` text,`created_at` datetime);
CREATE TABLE IF NOT EXISTS `audit_logs` (`id` integer PRIMARY KEY AUTOINCREMENT,`public_id` text NOT NULL,`actor_id` text,`actor_email` text,`method` text NOT NULL,`path` text NOT NULL,`params` text,`status` integer NOT NULL,`code` integer NOT NULL,`msg` text,`ip` text,`trace_id` text,`created_at` datetime);
CREATE TABLE IF NOT EXISTS `email_submissions` (`id` integer PRIMARY KEY AUTOINCREMENT,`public_id` text NOT NULL,`account_id` text NOT NULL,`identity_id` text NOT NULL,`email_id` text NOT NULL,`thread_id` text NOT NULL,`envelope` text NOT NULL,`send_at` datetime NOT NULL,`undo_status` text NOT NULL,`delivery_status` text NOT NULL,`content_hash` text NOT NULL,`message_id` text,`created_at` datetime NOT NULL);
CREATE TABLE IF NOT EXISTS `identities` (`id` integer PRIMARY KEY AUTOINCREMENT,`public_id` text NOT NULL,`account_id` text NOT NULL,`source` text NOT NULL,`provider_key` text,`email` text NOT NULL,`name` text,`reply_to` text,`bcc` text,`text_signature` text,`html_signature` text,`created_at` datetime,`updated_at` datetime);
CREATE TABLE IF NOT EXISTS `meta` (`key` text,`value` text NOT NULL,`updated_at` datetime,PRIMARY KEY (`key`));
CREATE TABLE IF NOT EXISTS `oauth_apps` (`provider` text,`client_id` text NOT NULL,`client_secret_sealed` text,`tenant` text,`secret_expires_at` datetime,`updated_by` text,`created_at` datetime,`updated_at` datetime,PRIMARY KEY (`provider`));
CREATE TABLE IF NOT EXISTS `object_change_floors` (`account_id` text,`type` text,`min_seq` integer NOT NULL,PRIMARY KEY (`account_id`,`type`));
CREATE TABLE IF NOT EXISTS `object_changes` (`seq` integer PRIMARY KEY AUTOINCREMENT,`account_id` text NOT NULL,`type` text NOT NULL,`object_id` text NOT NULL,`kind` text NOT NULL,`created_at` datetime NOT NULL);
CREATE TABLE IF NOT EXISTS `push_subscriptions` (`id` integer PRIMARY KEY AUTOINCREMENT,`public_id` text NOT NULL,`user_public_id` text NOT NULL,`credential_id` text NOT NULL DEFAULT "",`device_client_id` text NOT NULL,`url` text NOT NULL,`p256dh` text,`auth` text,`verification_code` text NOT NULL,`verified` numeric NOT NULL DEFAULT false,`expires` datetime NOT NULL,`types` text NOT NULL,`email_push` text NOT NULL,`created_at` datetime,`updated_at` datetime);
CREATE TABLE IF NOT EXISTS `settings` (`key` text,`value` text NOT NULL,`updated_at` datetime,`updated_by` text,PRIMARY KEY (`key`));
CREATE TABLE IF NOT EXISTS `upstream_metric_hours` (`account_id` text,`hour` datetime,`requests` integer NOT NULL DEFAULT 0,`rate_limited` integer NOT NULL DEFAULT 0,`push_count` integer NOT NULL DEFAULT 0,`push_buckets` text NOT NULL DEFAULT "",PRIMARY KEY (`account_id`,`hour`));
CREATE TABLE IF NOT EXISTS `upstreams` (`id` integer PRIMARY KEY AUTOINCREMENT,`public_id` text NOT NULL,`user_id` integer NOT NULL,`kind` text NOT NULL,`name` text NOT NULL,`email` text NOT NULL,`imap_host` text,`imap_port` integer,`imap_tls` text,`imap_username` text,`smtp_host` text,`smtp_port` integer,`smtp_tls` text,`smtp_username` text,`password_sealed` text,`smtp_password_sealed` text,`oauth_token_sealed` text,`proxy_mode` text NOT NULL DEFAULT "follow",`proxy_url` text,`proxy_password_sealed` text,`paused` numeric NOT NULL DEFAULT false,`is_default` numeric NOT NULL DEFAULT false,`address_pending` numeric NOT NULL DEFAULT false,`status` text NOT NULL DEFAULT "syncing",`status_code` integer,`status_since` datetime,`last_error` text,`server_caps` text,`sent_copy` text NOT NULL DEFAULT "auto",`created_at` datetime,`updated_at` datetime);
CREATE TABLE IF NOT EXISTS `users` (`id` integer PRIMARY KEY AUTOINCREMENT,`public_id` text NOT NULL,`email` text NOT NULL,`name` text NOT NULL,`password_hash` text NOT NULL,`role` text NOT NULL,`disabled` numeric NOT NULL DEFAULT false,`last_login_at` datetime,`created_at` datetime,`updated_at` datetime);

CREATE INDEX IF NOT EXISTS `idx_admin_sessions_expires_at` ON `admin_sessions`(`expires_at`);
CREATE UNIQUE INDEX IF NOT EXISTS `idx_admin_sessions_token_hash` ON `admin_sessions`(`token_hash`);
CREATE INDEX IF NOT EXISTS `idx_admin_sessions_user_id` ON `admin_sessions`(`user_id`);
CREATE UNIQUE INDEX IF NOT EXISTS `idx_app_passwords_prefix` ON `app_passwords`(`prefix`);
CREATE UNIQUE INDEX IF NOT EXISTS `idx_app_passwords_public_id` ON `app_passwords`(`public_id`);
CREATE INDEX IF NOT EXISTS `idx_app_passwords_user_id` ON `app_passwords`(`user_id`);
CREATE INDEX IF NOT EXISTS `idx_audit_logs_actor_id` ON `audit_logs`(`actor_id`);
CREATE INDEX IF NOT EXISTS `idx_audit_logs_created_at` ON `audit_logs`(`created_at`);
CREATE UNIQUE INDEX IF NOT EXISTS `idx_audit_logs_public_id` ON `audit_logs`(`public_id`);
CREATE INDEX IF NOT EXISTS `idx_email_submissions_created_at` ON `email_submissions`(`created_at`);
CREATE UNIQUE INDEX IF NOT EXISTS `idx_email_submissions_public_id` ON `email_submissions`(`public_id`);
CREATE INDEX IF NOT EXISTS `idx_identities_account_id` ON `identities`(`account_id`);
CREATE UNIQUE INDEX IF NOT EXISTS `idx_identities_public_id` ON `identities`(`public_id`);
CREATE INDEX IF NOT EXISTS `idx_object_changes` ON `object_changes`(`account_id`,`type`);
CREATE INDEX IF NOT EXISTS `idx_object_changes_created_at` ON `object_changes`(`created_at`);
CREATE INDEX IF NOT EXISTS `idx_push_subscriptions_credential_id` ON `push_subscriptions`(`credential_id`);
CREATE INDEX IF NOT EXISTS `idx_push_subscriptions_expires` ON `push_subscriptions`(`expires`);
CREATE UNIQUE INDEX IF NOT EXISTS `idx_push_subscriptions_public_id` ON `push_subscriptions`(`public_id`);
CREATE INDEX IF NOT EXISTS `idx_push_subscriptions_user_public_id` ON `push_subscriptions`(`user_public_id`);
CREATE INDEX IF NOT EXISTS `idx_submissions_account_sent` ON `email_submissions`(`account_id`,`send_at`);
CREATE INDEX IF NOT EXISTS `idx_submissions_dedupe` ON `email_submissions`(`account_id`,`email_id`);
CREATE INDEX IF NOT EXISTS `idx_upstream_metric_hours_hour` ON `upstream_metric_hours`(`hour`);
CREATE UNIQUE INDEX IF NOT EXISTS `idx_upstreams_public_id` ON `upstreams`(`public_id`);
CREATE INDEX IF NOT EXISTS `idx_upstreams_user` ON `upstreams`(`user_id`,`is_default`);
CREATE UNIQUE INDEX IF NOT EXISTS `idx_users_email` ON `users`(`email`);
CREATE UNIQUE INDEX IF NOT EXISTS `idx_users_public_id` ON `users`(`public_id`);
CREATE INDEX IF NOT EXISTS `idx_users_role` ON `users`(`role`);
