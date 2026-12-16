# Create a per-user Windows shortcut without installing or starting the app.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$python = Join-Path $root '.venv\Scripts\pythonw.exe'
$entry = Join-Path $PSScriptRoot 'desktop.py'
$icon = Join-Path $root 'desktop\assets\sentinel.ico'
foreach ($file in @($python, $entry, $icon, "$root\saved_models\wifi_ids_lgbm.pkl", "$root\saved_models\model_features.pkl")) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
        throw "Missing $file. See docs\INSTALL_WINDOWS.md."
    }
}

$path = Join-Path ([Environment]::GetFolderPath('DesktopDirectory')) 'WiFi Sentinel AI.lnk'
$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($path)
if ((Test-Path -LiteralPath $path) -and $shortcut.TargetPath -ne $python) {
    throw "A shortcut to another program already exists at $path. Rename it first."
}
$shortcut.TargetPath = $python
$shortcut.Arguments = '-B "' + $entry + '"'
$shortcut.WorkingDirectory = $root
$shortcut.IconLocation = "$icon,0"
$shortcut.Description = 'WiFi Sentinel AI'
$shortcut.Save()
Write-Output $path
