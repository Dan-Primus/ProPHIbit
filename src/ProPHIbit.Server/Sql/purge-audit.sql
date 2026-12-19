-- The only way the server can delete audit entries. It reads the retention period itself, so a caller can't pass a shorter one.
CREATE OR ALTER PROCEDURE audit.PurgeExpired AS
BEGIN
    SET NOCOUNT ON;
    -- 2190 days is Store.Defaults' value, for when the setting was never changed.
    DECLARE @days int = ISNULL((SELECT Value FROM dbo.Settings WHERE Name = 'retain_audit_days'), 2190);
    DECLARE @total int = 0, @deleted int = 1;
    -- Small batches keep the purge from blocking new entries.
    WHILE @deleted > 0
    BEGIN
        DELETE TOP (2000) FROM audit.Entries WHERE At < DATEADD(day, -@days, SYSUTCDATETIME());
        SET @deleted = @@ROWCOUNT;
        SET @total += @deleted;
    END;
    SELECT @total;
END;
