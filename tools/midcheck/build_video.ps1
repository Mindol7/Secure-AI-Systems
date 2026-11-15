param(
  [Parameter(Mandatory=$true)][string]$AssetDirectory,
  [Parameter(Mandatory=$true)][string]$OutputFile
)

$ErrorActionPreference = 'Stop'
$ffmpeg = (Get-Command ffmpeg -ErrorAction Stop).Source
$ffprobe = (Get-Command ffprobe -ErrorAction Stop).Source
$work = Join-Path $AssetDirectory 'segments'
New-Item -ItemType Directory -Force -Path $work | Out-Null

$sceneNames = @(
  '01_title','02_architecture','03_repository','04_home','05_normal_result',
  '06_attack_result','07_tests_top','08_tests_bottom','09_monitor','10_reproduce','11_closing'
)

$segments = @()
foreach ($name in $sceneNames) {
  $image = Join-Path $AssetDirectory "$name.png"
  $audio = Join-Path $AssetDirectory "$name.wav"
  $segment = Join-Path $work "$name.mp4"
  if (-not (Test-Path -LiteralPath $image)) { throw "Missing image: $image" }
  if (-not (Test-Path -LiteralPath $audio)) { throw "Missing audio: $audio" }
  $duration = [double](& $ffprobe -v error -show_entries format=duration -of default=nw=1:nk=1 -- $audio)
  $videoDuration = $duration + 0.45
  & $ffmpeg -y -hide_banner -loglevel error -loop 1 -framerate 30 -i $image -i $audio `
    -filter_complex "[0:v]scale=1920:1080:force_original_aspect_ratio=decrease,pad=1920:1080:(ow-iw)/2:(oh-ih)/2:color=#eef3f8,format=yuv420p[v]" `
    -map '[v]' -map '1:a:0' -t $videoDuration -c:v libx264 -preset medium -crf 19 -r 30 `
    -c:a aac -b:a 160k -ar 48000 -ac 2 -movflags +faststart $segment
  if ($LASTEXITCODE -ne 0) { throw "ffmpeg failed for $name" }
  $segments += $segment
}

$concat = Join-Path $work 'concat.txt'
$concatLines = $segments | ForEach-Object { "file '$($_.Replace("'", "''"))'" }
Set-Content -LiteralPath $concat -Value $concatLines -Encoding utf8

& $ffmpeg -y -hide_banner -loglevel error -f concat -safe 0 -i $concat -c copy -movflags +faststart $OutputFile
if ($LASTEXITCODE -ne 0) { throw 'Final concatenation failed' }

& $ffprobe -v error -show_entries format=duration,size:stream=codec_name,width,height,r_frame_rate `
  -of json -- $OutputFile
