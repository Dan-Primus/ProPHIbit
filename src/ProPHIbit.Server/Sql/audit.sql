IF OBJECT_ID('dbo.Audit') IS NULL
CREATE TABLE dbo.Audit (
    Id     bigint IDENTITY PRIMARY KEY,
    At     datetime2(3)  NOT NULL DEFAULT SYSUTCDATETIME(),
    Actor  nvarchar(128) NOT NULL,
    Action varchar(64)   NOT NULL,
    Detail nvarchar(400) NOT NULL
);
