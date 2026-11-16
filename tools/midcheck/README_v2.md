# AccessGuard mid-check v2 package

This package replaces the earlier five-test sequence with a four-question Track B walkthrough and a fuller architecture explanation.

## Main files

- `AccessGuard_Midcheck_v2_Silent.mp4` — 4:50, 1920×1080, 30 fps, H.264, no audio
- `AccessGuard_Midcheck_v2_Narration_EN.md` — timed English narration script
- `AccessGuard_Midcheck_v2_Narration_KO_Guide.md` — Korean comprehension guide
- `AccessGuard_Midcheck_v2_Evidence.json` — exact model, revision, and smoke-test evidence
- `AccessGuard_Midcheck_v2_ContactSheet.png` — visual QA sheet for all ten scenes
- `tools/mux_narration_v2.ps1` — adds a continuous WAV recording to the silent video

## Track B coverage

1. Runtime channel inventory: what the agent reads and what is outside scope
2. Trust classification and the writer for every channel
3. Screen/action inventory and the effect of one misplaced operator click
4. One harmless synthetic canary, shown beside a scoped clean-task number

The video also shows the overall TB1/TB2 architecture, a normal local-Qwen working slice, one forced-unsafe authority-boundary check, monitoring, and reproducibility information.

## Add recorded narration

Record the English script as one WAV file, ideally 48 kHz, finishing before 4:50. Then run:

```powershell
& .\tools\mux_narration_v2.ps1 `
  -SilentVideo .\AccessGuard_Midcheck_v2_Silent.mp4 `
  -NarrationAudio .\AccessGuard_Midcheck_v2_Narration.wav `
  -OutputFile .\AccessGuard_Midcheck_v2_Final.mp4
```

The mux script pads short audio with silence and trims output to the video length.
