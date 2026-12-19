-- Safe to run on every start. The audit trail has its own schema, so the server's login can be given less access to it.
IF SCHEMA_ID('audit') IS NULL EXEC ('CREATE SCHEMA audit AUTHORIZATION dbo');

IF OBJECT_ID('audit.Entries') IS NULL
CREATE TABLE audit.Entries (
    Id     bigint IDENTITY PRIMARY KEY,
    At     datetime2(3)   NOT NULL DEFAULT SYSUTCDATETIME(),
    Actor  nvarchar(128)  NOT NULL,
    Action varchar(64)    NOT NULL,
    Detail nvarchar(2000) NOT NULL
);

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID('audit.Entries') AND name = 'IX_Entries_At')
CREATE INDEX IX_Entries_At ON audit.Entries (At);
