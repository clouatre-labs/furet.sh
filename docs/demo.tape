Output docs/demo.gif
Set FontSize 22
Set Width 1000
Set Height 600
Set FontFamily "Cascadia Code NF"
Set Theme "Catppuccin Mocha"

# Keep the recording offline: no Clef/Cloudflare credentials.
Hide
Type "unset CLOUDFLARE_API_TOKEN CLOUDFLARE_ACCOUNT_ID CLEF_API_TOKEN CLEF_ACCOUNT_ID"
Enter
Show

Type "bash scripts/demo.sh"
Sleep 1s
Enter
Sleep 12s
