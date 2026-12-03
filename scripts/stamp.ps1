param(
    [Parameter(Mandatory=$true)][string]$Path,
    [string]$Note = "",
    [string]$TsaUrl = ""
)
$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
  [Console]::Error.WriteLine('Evidence file not found.')
  exit 2
}
$python = (Get-Command python -ErrorAction Stop).Source
& $python -m evidence_stamp.stamp_cli --path $Path --note $Note --tsa-url $TsaUrl
exit $LASTEXITCODE
