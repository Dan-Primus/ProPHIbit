-- Safe to run on every start. DatabaseSetup creates the logins first.
IF USER_ID('prophibit_app') IS NULL CREATE USER prophibit_app FOR LOGIN prophibit_app;
IF USER_ID('prophibit_reader') IS NULL CREATE USER prophibit_reader FOR LOGIN prophibit_reader;

-- The server: it can add audit entries but not change them, and can't alter tables.
GRANT SELECT, INSERT, UPDATE, DELETE ON SCHEMA::dbo TO prophibit_app;
GRANT SELECT, INSERT ON SCHEMA::audit TO prophibit_app;
GRANT EXECUTE ON audit.PurgeExpired TO prophibit_app;

-- People looking at the data with a tool such as SSMS.
GRANT SELECT ON SCHEMA::dbo TO prophibit_reader;
GRANT SELECT ON SCHEMA::audit TO prophibit_reader;
