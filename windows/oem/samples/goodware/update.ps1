# Legitimate admin script - should NOT match any attack rule
param([string]$Path = "C:\Logs")
Get-ChildItem $Path -Recurse | Where-Object { $_.Length -gt 1MB } |
  Sort-Object Length -Descending | Select-Object -First 20
Invoke-WebRequest https://repo.contoso-lab.example/tools/inventory.ps1 -UseBasicParsing
