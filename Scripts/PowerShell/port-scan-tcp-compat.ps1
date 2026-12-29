# License: GPL-3.0. Adapted from InfosecMatter Minimalistic-offensive-security-tools (port-scan-tcp-compat.ps1); modified 2026 by Pacific Northwest Computers. See NOTICE.md.
Function port-scan-tcp {
  param($hosts,$ports,[switch]$Rescan)
  if (!$ports) {
    Write-Host "usage: port-scan-tcp <host|hosts> <port|ports>"
    Write-Host " e.g.: port-scan-tcp 192.168.1.2 445"
    Write-Host " Ports already in .\scanresults.txt are shown from that file; add -Rescan to test them again.`n"
    return
  }
  $out = ".\scanresults.txt"
  foreach($p in [array]$ports) {
   foreach($h in [array]$hosts) {
    # Resume: an earlier result is reused, and marked, because the port may have changed since.
    # The host is escaped so that a dot matches only a dot; the newest line for the port wins.
    $x = (gc $out -EA SilentlyContinue | select-string ("^" + [regex]::Escape("$h,tcp,$p,")) | select-object -Last 1)
    if ($x -and -not $Rescan) {
      Write-Host "$($x.Line) (cached from $out; use -Rescan to test again)"
      continue
    }
    $msg = "$h,tcp,$p,"
    try {
      $t = new-Object system.Net.Sockets.TcpClient
      $c = $t.BeginConnect($h,$p,$null,$null)
      $w = $c.AsyncWaitHandle.WaitOne(1000,$false)
      # No answer within 1 s is reported as Filtered; a refused connection as Closed.
      $r = "Filtered"
      if ($w) {
        $null = $t.EndConnect($c)
        $r = "Open"
      }
      $t.Close();
    } catch {
      $e = $_.Exception
      if ($e.InnerException) { $e = $e.InnerException }
      if ($e -is [System.Net.Sockets.SocketException] -and
          $e.SocketErrorCode -eq [System.Net.Sockets.SocketError]::ConnectionRefused) {
        $r = "Closed"
      } else {
        $r = "Error"
      }
      if ($t) { $t.Close() }
    }
    $msg += $r
    Write-Host "$msg"
    echo $msg >>$out
   }
  }
}

# Examples:
#
# port-scan-tcp 10.10.0.1 137
# port-scan-tcp 10.10.0.1 (135,137,445)
# port-scan-tcp (gc .\ips.txt) 137
# port-scan-tcp (gc .\ips.txt) (135,137,445)
# 0..255 | foreach { port-scan-tcp 10.10.0.$_ 137 }
# 0..255 | foreach { port-scan-tcp 10.10.0.$_ (135,137,445) }
