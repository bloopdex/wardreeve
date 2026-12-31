-- The language that somebody reads, such as "fr". Empty: nobody has said, and the browser or the organization decides.
ALTER TABLE users ADD COLUMN language text NOT NULL DEFAULT '';
-- What an organization writes can differ from language to language. Without one, a text is for all of them.
ALTER TABLE mail_texts ADD COLUMN language text NOT NULL DEFAULT '';
ALTER TABLE mail_texts DROP CONSTRAINT mail_texts_pkey;
ALTER TABLE mail_texts ADD PRIMARY KEY (tenant_id, name, language);
