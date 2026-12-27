Output docs/demo.gif
Set FontSize 22
Set Width 1000
Set Height 600
Set FontFamily "Cascadia Code NF"
Set Theme "Catppuccin Mocha"

# Scene 1: Layer 0, keyless and offline (default).
Type "bash scripts/demo.sh"
Sleep 1.5s
Enter
Sleep 5s
Ctrl+L
Sleep 500ms

# Scene 2: the same review with the decision layer on (DEMO_LIVE=1;
# requires CLOUDFLARE_API_TOKEN/CLOUDFLARE_ACCOUNT_ID, see CONTRIBUTING.md).
Type "DEMO_LIVE=1 bash scripts/demo.sh"
Sleep 1.5s
Enter
Sleep 10s
