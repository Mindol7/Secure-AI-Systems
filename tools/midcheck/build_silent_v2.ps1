param(
  [Parameter(Mandatory=$true)][string]$AssetDirectory,
  [Parameter(Mandatory=$true)][string]$OutputFile,
  [string]$ManifestFile
)

$ErrorActionPreference = 'Stop'
$ffmpeg = (Get-Command ffmpeg -ErrorAction Stop).Source
$ffprobe = (Get-Command ffprobe -ErrorAction Stop).Source
if (-not $ManifestFile) {
  $ManifestFile = Join-Path $PSScriptRoot 'scene_manifest_v2.json'
}
$manifest = Get-Content -LiteralPath $ManifestFile -Raw -Encoding UTF8 | ConvertFrom-Json
$work = Join-Path $AssetDirectory 'segments'
New-Item -ItemType Directory -Force -Path $work | Out-Null

$segments = @()
$timeline = @()
$cursor = 0.0
foreach ($scene in $manifest.scenes) {
  $name = [string]$scene.name
  $duration = [double]$scene.duration
  $image = Join-Path $AssetDirectory "$name.png"
  $segment = Join-Path $work "$name.mp4"
  if (-not (Test-Path -LiteralPath $image)) { throw "Missing image: $image" }
  $frames = [math]::Ceiling($duration * [double]$manifest.fps)
  $fadeOut = [math]::Max(0.0, $duration - 0.35)
  $filter = "scale=1920:1080:force_original_aspect_ratio=decrease,pad=1920:1080:(ow-iw)/2:(oh-ih)/2:color=#edf3f9,zoompan=z='min(zoom+0.000035,1.018)':d=${frames}:s=1920x1080:fps=$($manifest.fps),fade=t=in:st=0:d=0.28:color=white,fade=t=out:st=${fadeOut}:d=0.28:color=white,format=yuv420p"
  $ffmpegArgs = @(
    '-y', '-hide_banner', '-loglevel', 'error', '-loop', '1', '-i', $image,
    '-vf', $filter, '-t', [string]$duration, '-an', '-c:v', 'libx264',
    '-preset', 'medium', '-crf', '18', '-r', [string]$manifest.fps,
    '-pix_fmt', 'yuv420p', '-movflags', '+faststart', $segment
  )
  & $ffmpeg @ffmpegArgs
  if ($LASTEXITCODE -ne 0) { throw "ffmpeg failed for $name" }
  $segments += $segment
  $timeline += [pscustomobject]@{
    name = $name
    start_seconds = [math]::Round($cursor, 3)
    duration_seconds = $duration
    end_seconds = [math]::Round($cursor + $duration, 3)
  }
  $cursor += $duration
}

$concat = Join-Path $work 'concat.txt'
$concatLines = $segments | ForEach-Object { "file '$($_.Replace("'", "''"))'" }
Set-Content -LiteralPath $concat -Value $concatLines -Encoding utf8
$concatArgs = @(
  '-y', '-hide_banner', '-loglevel', 'error', '-f', 'concat', '-safe', '0',
  '-i', $concat, '-c', 'copy', '-movflags', '+faststart', $OutputFile
)
& $ffmpeg @concatArgs
if ($LASTEXITCODE -ne 0) { throw 'Final concatenation failed' }

$timelineFile = [IO.Path]::ChangeExtension($OutputFile, '.timeline.json')
[pscustomobject]@{
  title = $manifest.title
  language = $manifest.language
  resolution = $manifest.resolution
  fps = $manifest.fps
  total_seconds = [math]::Round($cursor, 3)
  scenes = $timeline
} | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $timelineFile -Encoding utf8

& $ffprobe -v error -show_entries format=duration,size:stream=codec_name,width,height,r_frame_rate -of json -- $OutputFile
