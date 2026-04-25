$Path = "G:\my_prolog projects\A Simple Firewall Rule Expert System\v1.3\logs.csv"
while($true) {
    try {
        $Connections = Get-NetTCPConnection -State Established | 
                       Where-Object { $_.RemoteAddress -ne "127.0.0.1" -and $_.RemoteAddress -ne "0.0.0.0" }
        
        foreach ($Conn in $Connections) {
            $Line = '"' + $Conn.LocalAddress + '","' + $Conn.RemoteAddress + '",' + $Conn.RemotePort + ',"tcp"'
            $Line | Out-File -FilePath $Path -Append -Encoding ascii
        }
    } catch {
    }
    Start-Sleep -Seconds 5
}