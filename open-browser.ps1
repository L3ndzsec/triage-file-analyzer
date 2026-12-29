param([Parameter(Mandatory = $true)][string]$Url)

Start-Sleep -Milliseconds 1400
$candidates = @(
  "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
  "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
  "$env:LocalAppData\Google\Chrome\Application\chrome.exe"
)
$chrome = $candidates | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -First 1
if (-not $chrome) {
  $command = Get-Command chrome.exe -ErrorAction SilentlyContinue
  if ($command) { $chrome = $command.Source }
}
if ($chrome) { Start-Process -FilePath $chrome -ArgumentList @("--new-window", $Url) }
else { Start-Process $Url }
