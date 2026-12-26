param(
    [Parameter(Position = 0)][string]$Tool,
    [Parameter(ValueFromRemainingArguments = $true)][string[]]$ToolArguments,
    [switch]$Check
)
$ErrorActionPreference = 'Stop'
$taskPython = (Get-Command python -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1).Source
if (-not $taskPython) {
    throw 'Python is not on PATH. The workspace requires Python 3.13 on PATH; or run toolkit/run-vc5.py with an explicit interpreter.'
}
$taskLauncher = Join-Path $PSScriptRoot 'run-vc5.py'
if ($Check) {
    if ($Tool) { & $taskPython -B $taskLauncher --check $Tool }
    else { & $taskPython -B $taskLauncher --check }
} else {
    if ([string]::IsNullOrWhiteSpace($Tool)) { throw 'Supply a VC5 tool name, or -Check.' }
    & $taskPython -B $taskLauncher $Tool @ToolArguments
}
exit $LASTEXITCODE
