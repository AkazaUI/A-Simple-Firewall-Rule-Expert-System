$Path = "G:\my_prolog projects\A Simple Firewall Rule Expert System\logs.csv"

Write-Host "LogiGuard Monitor is running... [Ctrl+C to Stop]" -ForegroundColor Cyan

$History = @()

while($true) {
    $CurrentStats = Get-NetTCPConnection | Where-Object { $_.RemoteAddress -ne "127.0.0.1" -and $_.RemoteAddress -ne "0.0.0.0" }
    
    $NewEntries = @()
    foreach ($Conn in $CurrentStats) {
        $ID = "$($Conn.RemoteAddress)-$($Conn.RemotePort)"
        if ($History -notcontains $ID) {
            $History += $ID
            $NewEntries += '"' + $Conn.LocalAddress + '","' + $Conn.RemoteAddress + '",' + $Conn.RemotePort + ',"tcp"'
        }
    }
    if ($NewEntries.Count -gt 0) {
        $NewEntries | Out-File -FilePath $Path -Append -Encoding ascii
        Write-Host "📡 Added $($NewEntries.Count) new connections to logs.csv" -ForegroundColor Yellow
    }
    Start-Sleep -Seconds 2 
}