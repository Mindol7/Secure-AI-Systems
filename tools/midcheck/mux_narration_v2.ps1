param(
  [Parameter(Mandatory=$true)][string]$SilentVideo,
  [Parameter(Mandatory=$true)][string]$NarrationAudio,
  [Parameter(Mandatory=$true)][string]$OutputFile
)

$ErrorActionPreference = 'Stop'
$ffmpeg = (Get-Command ffmpeg -ErrorAction Stop).Source
$ffprobe = (Get-Command ffprobe -ErrorAction Stop).Source
$duration = [double](& $ffprobe -v error -show_entries format=duration -of default=nw=1:nk=1 -- $SilentVideo)
$filter = "[1:a]aresample=48000,apad=pad_dur=$duration[a]"
$ffmpegArgs = @(
  '-y', '-hide_banner', '-loglevel', 'error', '-i', $SilentVideo,
  '-i', $NarrationAudio, '-filter_complex', $filter, '-map', '0:v:0',
  '-map', '[a]', '-t', [string]$duration, '-c:v', 'copy', '-c:a', 'aac',
  '-b:a', '192k', '-ar', '48000', '-movflags', '+faststart', $OutputFile
)
& $ffmpeg @ffmpegArgs
if ($LASTEXITCODE -ne 0) { throw 'Narration mux failed' }
& $ffprobe -v error -show_entries format=duration,size:stream=codec_name,width,height -of json -- $OutputFile
