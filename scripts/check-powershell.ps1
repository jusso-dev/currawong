# Parse every rendered onboarding script with the PowerShell language parser.
# The Exchange cmdlets are not run or looked up: this finds syntax errors only.
# Usage: pwsh scripts/check-powershell.ps1
$golden = Join-Path $PSScriptRoot "../crates/admin/tests/golden"
$failed = 0
$files = @(Get-ChildItem -Path $golden -Recurse -Filter *.ps1)
foreach ($file in $files) {
    $errors = $null
    $tokens = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors)
    foreach ($problem in $errors) {
        Write-Output "$($file.FullName):$($problem.Extent.StartLineNumber): $($problem.Message)"
        $failed++
    }
}
Write-Output "$($files.Count) scripts parsed, $failed errors"
if ($failed -gt 0 -or $files.Count -eq 0) { exit 1 }
