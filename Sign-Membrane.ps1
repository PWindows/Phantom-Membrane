[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Directory,
    [Parameter(Mandatory)][ValidatePattern('^[A-Fa-f0-9]{40}$')][string]$SignerFingerprint
)
# Run on the release workstation, never on the untrusted build worker.
$ErrorActionPreference='Stop'
$Directory=(Resolve-Path -LiteralPath $Directory).ProviderPath
$path=Join-Path $Directory 'manifest.json'
if (Test-Path -LiteralPath "$path.asc") {throw 'A signature already exists.'}
$m=[IO.File]::ReadAllText($path) | ConvertFrom-Json
if ($m.schema -ne 1 -or $m.guestApi -ne 1 -or $m.codename -cne 'trixie' -or $m.arch -cne 'amd64') {throw 'Unsupported manifest.'}
foreach ($asset in @(@('packages.txt',$m.packagesSha256),@('membrane.vhdx.gz',$m.archiveSha256))) {
    if ((Get-FileHash -LiteralPath (Join-Path $Directory $asset[0])).Hash -ne $asset[1]) {throw "Release asset mismatch: $($asset[0])"}
}
$hash=(Get-FileHash -LiteralPath $path).Hash
& gpg.exe --no-options --local-user "$SignerFingerprint!" --digest-algo SHA256 --armor --detach-sign --output "$path.asc" $path
if ($LASTEXITCODE -or (Get-FileHash -LiteralPath $path).Hash -ne $hash) {throw 'Signing failed or manifest changed.'}
[pscustomobject]@{Version=$m.version;Directory=$Directory;SignerFingerprint=$SignerFingerprint;ManifestSha256=$hash}
