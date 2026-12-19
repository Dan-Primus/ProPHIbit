-- Safe to run on every start.
IF OBJECT_ID('dbo.Users') IS NULL
CREATE TABLE dbo.Users (
    Name       nvarchar(128) NOT NULL PRIMARY KEY,
    TokenHash  binary(32)    NOT NULL UNIQUE,
    IsAdmin    bit           NOT NULL,
    CreatedAt  datetime2(3)  NOT NULL DEFAULT SYSUTCDATETIME(),
    DisabledAt datetime2(3)  NULL
);

IF OBJECT_ID('dbo.Settings') IS NULL
CREATE TABLE dbo.Settings (
    Name  varchar(64) NOT NULL PRIMARY KEY,
    Value int         NOT NULL
);

IF OBJECT_ID('dbo.Checks') IS NULL
BEGIN
    CREATE TABLE dbo.Checks (
        CheckId       uniqueidentifier NOT NULL PRIMARY KEY NONCLUSTERED,
        At            datetime2(3)     NOT NULL DEFAULT SYSUTCDATETIME(),
        UserName      nvarchar(128)    NOT NULL,
        Machine       nvarchar(128)    NULL,
        SessionId     nvarchar(128)    NULL,
        PromptId      nvarchar(128)    NULL,
        Event         varchar(32)      NOT NULL,
        ToolName      nvarchar(256)    NULL,
        Action        varchar(16)      NOT NULL,
        PolicyVersion nvarchar(64)     NOT NULL,
        Flags         varchar(200)     NOT NULL,
        DurationMs    int              NOT NULL,
        MaskedContent nvarchar(max)    NULL
    );
    CREATE CLUSTERED INDEX IX_Checks_At ON dbo.Checks (At);
    CREATE INDEX IX_Checks_User ON dbo.Checks (UserName, At);
    CREATE INDEX IX_Checks_Prompt ON dbo.Checks (PromptId);
END;

-- Positions count Unicode characters, as Presidio reports them.
IF OBJECT_ID('dbo.Findings') IS NULL
BEGIN
    CREATE TABLE dbo.Findings (
        CheckId  uniqueidentifier NOT NULL REFERENCES dbo.Checks ON DELETE CASCADE,
        Type     varchar(64)      NOT NULL,
        StartPos int              NOT NULL,
        EndPos   int              NOT NULL,
        Score    float            NOT NULL
    );
    CREATE CLUSTERED INDEX IX_Findings_Check ON dbo.Findings (CheckId);
END;

-- Content is AES-256-GCM: 12-byte nonce, 16-byte tag, ciphertext.
IF OBJECT_ID('dbo.Originals') IS NULL
BEGIN
    CREATE TABLE dbo.Originals (
        CheckId uniqueidentifier NOT NULL PRIMARY KEY NONCLUSTERED REFERENCES dbo.Checks ON DELETE CASCADE,
        At      datetime2(3)     NOT NULL DEFAULT SYSUTCDATETIME(),
        Content varbinary(max)   NOT NULL
    );
    CREATE CLUSTERED INDEX IX_Originals_At ON dbo.Originals (At);
END;

-- People who sign in to the website. Separate from dbo.Users, which holds the plugin's tokens.
IF OBJECT_ID('dbo.SiteUsers') IS NULL
CREATE TABLE dbo.SiteUsers (
    Name         nvarchar(128)    NOT NULL PRIMARY KEY,
    PasswordHash binary(48)       NOT NULL, -- 16-byte salt, 32-byte PBKDF2-SHA256
    Roles        varchar(100)     NOT NULL,
    Stamp        uniqueidentifier NOT NULL, -- changing it ends the person's sessions
    CreatedAt    datetime2(3)     NOT NULL DEFAULT SYSUTCDATETIME(),
    DisabledAt   datetime2(3)     NULL
);

-- Published detection rules. The newest row is in force. Rows are never changed.
IF OBJECT_ID('dbo.Policies') IS NULL
CREATE TABLE dbo.Policies (
    Id          int IDENTITY  NOT NULL PRIMARY KEY,
    Version     nvarchar(64)  NOT NULL UNIQUE,
    Json        nvarchar(max) NOT NULL,
    PublishedBy nvarchar(128) NOT NULL,
    Note        nvarchar(600) NOT NULL,
    At          datetime2(3)  NOT NULL DEFAULT SYSUTCDATETIME()
);

IF OBJECT_ID('dbo.PolicyDrafts') IS NULL
CREATE TABLE dbo.PolicyDrafts (
    UserName nvarchar(128) NOT NULL PRIMARY KEY,
    Json     nvarchar(max) NOT NULL,
    BasedOn  nvarchar(64)  NOT NULL
);

-- Made-up texts that rules are tested against. MustMask is a JSON array; empty means nothing should be masked.
IF OBJECT_ID('dbo.Examples') IS NULL
CREATE TABLE dbo.Examples (
    Id       int IDENTITY   NOT NULL PRIMARY KEY,
    Text     nvarchar(1000) NOT NULL,
    MustMask nvarchar(max)  NOT NULL,
    AddedBy  nvarchar(128)  NOT NULL,
    At       datetime2(3)   NOT NULL DEFAULT SYSUTCDATETIME()
);
