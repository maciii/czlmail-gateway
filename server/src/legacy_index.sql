CREATE TABLE index_meta(id integer PRIMARY KEY AUTOINCREMENT,generation integer NOT NULL,
 seq integer NOT NULL DEFAULT 0,mailbox_seq integer NOT NULL DEFAULT 0,email_seq integer NOT NULL DEFAULT 0,
 thread_seq integer NOT NULL DEFAULT 0,min_seq integer NOT NULL DEFAULT 0,ready numeric NOT NULL DEFAULT false,
 last_full_sync datetime,updated_at datetime);
CREATE TABLE mailboxes(id text PRIMARY KEY,name text NOT NULL,delimiter text,parent_id text,role text,attrs text,
 no_select numeric,subscribed numeric,sort_order integer,upstream_id text,hidden numeric NOT NULL DEFAULT false,
 virtual numeric NOT NULL DEFAULT false,label text,uid_validity integer,uid_next integer,highest_mod_seq integer,
 messages integer,unseen integer,synced_at datetime,changed_at datetime);
CREATE UNIQUE INDEX idx_mailboxes_name ON mailboxes(name);
CREATE INDEX idx_mailboxes_parent_id ON mailboxes(parent_id);
CREATE INDEX idx_mailboxes_role ON mailboxes(role);
CREATE INDEX idx_mailboxes_upstream_id ON mailboxes(upstream_id);
CREATE TABLE emails(id text PRIMARY KEY,thread_id text NOT NULL,upstream_id text,upstream_thread_id text,message_id text,
 in_reply_to text,refs text,subject text,from_addr text,sender text,reply_to text,to_addr text,cc text,bcc text,sent_at datetime,
 received_at datetime NOT NULL,size integer NOT NULL,preview text,has_attachment numeric NOT NULL DEFAULT false,
 keywords text NOT NULL,seen numeric NOT NULL DEFAULT false,flagged numeric NOT NULL DEFAULT false,draft numeric NOT NULL DEFAULT false,
 answered numeric NOT NULL DEFAULT false,body_structure text,orphaned_from text,trash_labels text,created_at datetime);
CREATE INDEX idx_emails_thread_id ON emails(thread_id);
CREATE INDEX idx_emails_upstream_id ON emails(upstream_id);
CREATE INDEX idx_emails_upstream_thread_id ON emails(upstream_thread_id);
CREATE INDEX idx_emails_message_id ON emails(message_id);
CREATE INDEX idx_emails_received_at ON emails(received_at);
CREATE INDEX idx_emails_orphaned_from ON emails(orphaned_from);
CREATE TABLE memberships(mailbox_id text,uid integer,email_id text NOT NULL,mod_seq integer,PRIMARY KEY(mailbox_id,uid));
CREATE INDEX idx_memberships_email_id ON memberships(email_id);
CREATE TABLE email_refs(message_id text,email_id text,PRIMARY KEY(message_id,email_id));
CREATE INDEX idx_email_refs_email_id ON email_refs(email_id);
CREATE TABLE changelog(seq integer PRIMARY KEY,type text NOT NULL,object_id text NOT NULL,kind text NOT NULL,created_at datetime NOT NULL);
CREATE INDEX idx_changelog_type_seq ON changelog(type,seq);
CREATE INDEX idx_changelog_created_at ON changelog(created_at);
CREATE TABLE deleted_drafts(email_id text PRIMARY KEY,body_structure text NOT NULL,deleted_at datetime NOT NULL);
CREATE INDEX idx_deleted_drafts_deleted_at ON deleted_drafts(deleted_at);
