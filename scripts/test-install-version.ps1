# Exercise the installer offline without running its setup steps.
. (Join-Path $PSScriptRoot "../install.ps1") -SourceOnly

function Invoke-RestMethod { return @{ tag_name = "v4.4.0" } }
if ((Get-LatestVersion) -ne "v4.4.0") { throw "Wrong release tag" }

function git {
    $branch = [Array]::IndexOf($args, "--branch")
    if ($branch -lt 0 -or $args[$branch + 1] -ne $expectedRef) { throw "Unexpected clone ref" }
    $script:LASTEXITCODE = [int]($expectedRef -eq "missing")
}
foreach ($expectedRef in @("v4.4.0", "main")) {
    Copy-CrustSource $expectedRef "unused"
}
$expectedRef = "missing"
try {
    Copy-CrustSource $expectedRef "unused"
    throw "Accepted an unavailable ref"
} catch {
    if ($_.Exception.Message -notlike "Cannot clone *") { throw }
} finally {
    $script:LASTEXITCODE = 0
}

function Invoke-RestMethod { return @{} }
try {
    Get-LatestVersion
    throw "Accepted a response without a tag"
} catch {
    if ($_.Exception.Message -notlike "Cannot resolve *") { throw }
}
