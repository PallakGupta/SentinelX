$destination = "$env:LOCALAPPDATA\SentinelX-logins.xml"
$tempFile = "$env:LOCALAPPDATA\SentinelX-logins.tmp"

Write-Host "SentinelX Log Collector Started" -ForegroundColor Green

while ($true) {

    try {

        $events = @(
            Get-WinEvent -FilterHashtable @{
                LogName = 'Security'
                Id = 4624, 4625
            } -MaxEvents 500 -ErrorAction Stop
        )

        if ($events.Count -gt 0) {

            $events |
            ForEach-Object {
                $_.ToXml()
            } |
            Set-Content -LiteralPath $tempFile `
                -Encoding UTF8 -ErrorAction Stop

            if (Test-Path -LiteralPath $destination) {
               [System.IO.File]::Replace(
    $tempFile,
    $destination,
    [System.Management.Automation.Language.NullString]::Value
)
            }
            else {
                [System.IO.File]::Move(
                    $tempFile,
                    $destination
                )
            }

            $time = Get-Date -Format "yyyy-MM-dd HH:mm:ss"

            Write-Host "[$time] Collected $($events.Count) events" `
                -ForegroundColor Green
        }

    }
    catch {

        Write-Host "Collection failed: $($_.Exception.Message)" `
            -ForegroundColor Red
    }

    Start-Sleep -Seconds 30
}