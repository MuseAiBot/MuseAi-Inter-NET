# Verify a downloaded file against checksums.txt (Open Tether / FedNet Open Tether).
# Revised 2026-11-30: the old version threw "Expected exactly one SHA-256
# entry" whenever a line was a placeholder, so it could never run while
# any hash was missing. This version skips comment and placeholder lines
# with a clear warning, verifies a real 64-hex entry when one exists, and
# fails loudly when no real entry exists. Use -Strict in CI to fail on
# placeholders instead of warning.
param(
  [Parameter(Mandatory = $true)]
  [string]$File,

  [Parameter(Mandatory = $true)]
  [string]$ExpectedFilename,

  [switch]$Strict
)

$checksumsPath = "$PSScriptRoot\..\checksums.txt"
$lines = Get-Content $checksumsPath

$real = @($lines | Where-Object {
  $_ -match "^[A-Fa-f0-9]{64}\s{2,}$([regex]::Escape($ExpectedFilename))$"
})

$placeholder = @($lines | Where-Object {
  $_ -match [regex]::Escape($ExpectedFilename) -and $_ -notmatch "^[A-Fa-f0-9]{64}\s"
})

if ($placeholder.Count -gt 0) {
  $msg = "No real SHA-256 hash in checksums.txt for '$ExpectedFilename' (placeholder line present). File is NOT verified."
  if ($Strict) { throw $msg }
  Write-Warning $msg
}

if ($real.Count -eq 0) {
  throw "No SHA-256 entry at all for '$ExpectedFilename' in checksums.txt. File is NOT verified."
}
if ($real.Count -ne 1) {
  throw "Expected exactly one SHA-256 entry for '$ExpectedFilename', found $($real.Count)."
}

$expected = (($real[0] -split "\s+")[0]).ToUpperInvariant()
$actual = (Get-FileHash -Algorithm SHA256 $File).Hash.ToUpperInvariant()

if ($actual -ne $expected) {
  throw (
    "SHA-256 mismatch for '$ExpectedFilename'. " +
    "Expected $expected; got $actual."
  )
}

Write-Host "SHA-256 verified for $ExpectedFilename"
