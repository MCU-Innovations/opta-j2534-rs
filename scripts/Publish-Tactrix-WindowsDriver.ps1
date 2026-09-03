#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$AwsProfile = 'codex-operator',
    [string]$BucketName = 'asset.mbtools.com',
    [string]$ObjectKey = 'installer/opta-j2534-0404-tactrix.zip',
    [string]$CloudFrontDistributionId = 'E1GNAG37GLZ5B5',
    [string]$SigningToolsDirectory = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Invoke-NativeCommand {
    param(
        [Parameter(Mandatory = $true)]
        [scriptblock]$Command,

        [Parameter(Mandatory = $true)]
        [string]$FailureMessage
    )

    & $Command
    if ($LASTEXITCODE -ne 0) {
        throw "$FailureMessage Exit code: $LASTEXITCODE."
    }
}

function Get-Sha256 {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

function Assert-ZipContents {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [string[]]$ExpectedNames
    )

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::OpenRead($Path)
    try {
        $actualNames = @($archive.Entries | ForEach-Object FullName | Sort-Object)
        $expected = @($ExpectedNames | Sort-Object)
        if ($actualNames.Count -ne $expected.Count) {
            throw "ZIP contains $($actualNames.Count) entries; expected $($expected.Count)."
        }

        for ($index = 0; $index -lt $expected.Count; $index++) {
            if ($actualNames[$index] -cne $expected[$index]) {
                throw "Unexpected ZIP entry '$($actualNames[$index])'; expected '$($expected[$index])'."
            }
        }
    } finally {
        $archive.Dispose()
    }
}

$repositoryRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).ProviderPath
if ([string]::IsNullOrWhiteSpace($SigningToolsDirectory)) {
    $SigningToolsDirectory = Join-Path $repositoryRoot '..\pdu\Output'
}
$SigningToolsDirectory = (Resolve-Path -LiteralPath $SigningToolsDirectory).ProviderPath

$signScript = Join-Path $SigningToolsDirectory 'Sign-WithYubiKey.ps1'
$verifyScript = Join-Path $SigningToolsDirectory 'Verify-AuthenticodeSignatures.ps1'
$targetTriple = 'i686-pc-windows-msvc'
$releaseDirectory = Join-Path $repositoryRoot "target\$targetTriple\release"
$dllName = 'opta_j2534_0404_tactrix.dll'
$infName = 'opta_j2534_0404.inf'
$catName = 'opta_j2534_0404.cat'
$dllPath = Join-Path $releaseDirectory $dllName
$infPath = Join-Path $releaseDirectory $infName
$catPath = Join-Path $releaseDirectory $catName
$artifactDirectory = Join-Path $repositoryRoot 'target\release-artifacts'
$zipPath = Join-Path $artifactDirectory 'opta-j2534-0404-tactrix.zip'
$publicDownloadPath = Join-Path ([IO.Path]::GetTempPath()) (
    'opta-j2534-0404-tactrix-' + [Guid]::NewGuid().ToString('N') + '.zip')

foreach ($requiredPath in @($signScript, $verifyScript)) {
    if (-not (Test-Path -LiteralPath $requiredPath -PathType Leaf)) {
        throw "Required signing tool was not found: $requiredPath"
    }
}

$cargo = (Get-Command cargo.exe -ErrorAction Stop).Source
$powershell = (Get-Command powershell.exe -ErrorAction Stop).Source
$aws = (Get-Command aws.exe -ErrorAction Stop).Source
$signToolCandidates = @(
    Get-ChildItem -LiteralPath 'C:\Program Files (x86)\Windows Kits\10\bin' `
        -Filter signtool.exe `
        -File `
        -Recurse `
        -ErrorAction SilentlyContinue |
        Where-Object { $_.Directory.Name -eq 'x64' } |
        Sort-Object FullName -Descending
)
if ($signToolCandidates.Count -eq 0) {
    throw 'The Windows SDK x64 signtool.exe was not found.'
}
$signTool = $signToolCandidates[0].FullName

Push-Location $repositoryRoot
try {
    Invoke-NativeCommand `
        -FailureMessage 'The Tactrix protocol tests failed.' `
        -Command {
            & $cargo test `
                -p j2534-core `
                --features device-tactrix,rusb-vendored `
                --target x86_64-pc-windows-msvc
        }

    Invoke-NativeCommand `
        -FailureMessage 'The Tactrix release build failed.' `
        -Command {
            & $cargo xtask build `
                --device tactrix `
                --api 0404 `
                --release `
                --target $targetTriple
        }

    foreach ($requiredPath in @($dllPath, $infPath, $catPath)) {
        if (-not (Test-Path -LiteralPath $requiredPath -PathType Leaf)) {
            throw "The release build did not produce: $requiredPath"
        }
    }

    foreach ($signedPath in @($dllPath, $catPath)) {
        Invoke-NativeCommand `
            -FailureMessage "EV signing failed for '$signedPath'." `
            -Command {
                & $powershell `
                    -NoLogo `
                    -NoProfile `
                    -ExecutionPolicy Bypass `
                    -File $signScript `
                    -FilePath $signedPath `
                    -Name 'OPTA Tactrix J2534 Driver'
            }

        Invoke-NativeCommand `
            -FailureMessage "Authenticode verification failed for '$signedPath'." `
            -Command {
                & $powershell `
                    -NoLogo `
                    -NoProfile `
                    -ExecutionPolicy Bypass `
                    -File $verifyScript `
                    -Path $signedPath
            }
    }

    Invoke-NativeCommand `
        -FailureMessage 'The INF is not covered by the signed catalog.' `
        -Command {
            & $signTool verify /pa /c $catPath $infPath
        }

    New-Item -ItemType Directory -Path $artifactDirectory -Force | Out-Null
    if (Test-Path -LiteralPath $zipPath) {
        Remove-Item -LiteralPath $zipPath -Force
    }
    Compress-Archive `
        -LiteralPath @($dllPath, $infPath, $catPath) `
        -DestinationPath $zipPath `
        -CompressionLevel Optimal
    Assert-ZipContents `
        -Path $zipPath `
        -ExpectedNames @($dllName, $infName, $catName)

    $dllSha256 = Get-Sha256 -Path $dllPath
    $infSha256 = Get-Sha256 -Path $infPath
    $catSha256 = Get-Sha256 -Path $catPath
    $zipSha256 = Get-Sha256 -Path $zipPath

    Invoke-NativeCommand `
        -FailureMessage "AWS SSO profile '$AwsProfile' is not authenticated." `
        -Command {
            & $aws sts get-caller-identity `
                --profile $AwsProfile `
                --output json
        }

    $metadata = @(
        "sha256=$zipSha256",
        "dll-sha256=$dllSha256",
        "inf-sha256=$infSha256",
        "cat-sha256=$catSha256"
    ) -join ','
    Invoke-NativeCommand `
        -FailureMessage "S3 upload failed for s3://$BucketName/$ObjectKey." `
        -Command {
            & $aws s3api put-object `
                --bucket $BucketName `
                --key $ObjectKey `
                --body $zipPath `
                --content-type application/zip `
                --cache-control no-cache `
                --server-side-encryption AES256 `
                --metadata $metadata `
                --profile $AwsProfile `
                --output json
        }

    $headJson = & $aws s3api head-object `
        --bucket $BucketName `
        --key $ObjectKey `
        --profile $AwsProfile `
        --output json
    if ($LASTEXITCODE -ne 0) {
        throw "Could not read back s3://$BucketName/$ObjectKey."
    }
    $head = $headJson | ConvertFrom-Json
    if ([string]$head.Metadata.sha256 -cne $zipSha256) {
        throw "S3 SHA-256 metadata mismatch for s3://$BucketName/$ObjectKey."
    }
    if ([long]$head.ContentLength -ne (Get-Item -LiteralPath $zipPath).Length) {
        throw "S3 content length mismatch for s3://$BucketName/$ObjectKey."
    }

    $invalidationId = & $aws cloudfront create-invalidation `
        --distribution-id $CloudFrontDistributionId `
        --paths "/$ObjectKey" `
        --query 'Invalidation.Id' `
        --output text `
        --profile $AwsProfile
    if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($invalidationId)) {
        throw "CloudFront invalidation failed for /$ObjectKey."
    }
    Invoke-NativeCommand `
        -FailureMessage "CloudFront invalidation '$invalidationId' did not complete." `
        -Command {
            & $aws cloudfront wait invalidation-completed `
                --distribution-id $CloudFrontDistributionId `
                --id $invalidationId `
                --profile $AwsProfile
        }

    $publicUri = 'https://' + $BucketName + '/' + $ObjectKey
    Invoke-WebRequest -Uri $publicUri -OutFile $publicDownloadPath -UseBasicParsing
    $publicSha256 = Get-Sha256 -Path $publicDownloadPath
    if ($publicSha256 -cne $zipSha256) {
        throw "Public artifact SHA-256 mismatch at $publicUri."
    }

    [pscustomobject]@{
        Artifact = $zipPath
        PublicUri = $publicUri
        S3Uri = "s3://$BucketName/$ObjectKey"
        ZipSha256 = $zipSha256
        DllSha256 = $dllSha256
        InfSha256 = $infSha256
        CatSha256 = $catSha256
        CloudFrontInvalidationId = $invalidationId
    } | ConvertTo-Json
} finally {
    Pop-Location
    if (Test-Path -LiteralPath $publicDownloadPath) {
        Remove-Item -LiteralPath $publicDownloadPath -Force
    }
}
