param([string] $AmneziaPath)

$ErrorActionPreference = 'Stop'
if (-not $AmneziaPath) {
    $AmneziaPath = @($env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:LOCALAPPDATA) |
        Where-Object { $_ } |
        ForEach-Object { Join-Path $_ 'AmneziaVPN\AmneziaVPN.exe' } |
        Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } |
        Select-Object -First 1
}
if (-not $AmneziaPath) {
    throw 'AmneziaVPN was not found. Run again with -AmneziaPath and the path to AmneziaVPN.exe.'
}
$target = Get-Item -LiteralPath $AmneziaPath
if ($target.PSIsContainer -or $target.Name -ine 'AmneziaVPN.exe' -or $target.FullName.StartsWith('\\')) {
    throw 'Choose the installed local AmneziaVPN.exe.'
}

$root = 'HKCU:\Software\Classes\autovpn-amnezia'
New-Item -Path $root -Force | Out-Null
Set-Item -LiteralPath $root -Value 'URL:AutoVPN Amnezia Launcher'
New-ItemProperty -LiteralPath $root -Name 'URL Protocol' -Value '' -PropertyType String -Force | Out-Null
$launch = Join-Path $root 'shell\open\command'
New-Item -Path $launch -Force | Out-Null
# Deliberately omit %1. The browser address is not an argument to the VPN client.
Set-Item -LiteralPath $launch -Value ('"' + $target.FullName + '"')
Write-Host 'AutoVPN links can now open AmneziaVPN for this Windows user.'
