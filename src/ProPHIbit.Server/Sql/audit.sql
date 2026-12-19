IF OBJECT_ID('dbo.Audit') IS NULL
CREATE TABLE dbo.Audit (
    Id     bigint IDENTITY PRIMARY KEY,
    At     datetime2(3)  NOT NULL DEFAULT SYSUTCDATETIME(),
    Actor  nvarchar(128) NOT NULL,
    Action varchar(64)   NOT NULL,
    Detail nvarchar(400) NOT NULL
);

-- Reasons and search text need more room than the first version had.
IF COL_LENGTH('dbo.Audit', 'Detail') < 4000
ALTER TABLE dbo.Audit ALTER COLUMN Detail nvarchar(2000) NOT NULL;

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID('dbo.Audit') AND name = 'IX_Audit_At')
CREATE INDEX IX_Audit_At ON dbo.Audit (At);
