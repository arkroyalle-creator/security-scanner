powershell.exe -NoProfile -Command "Get-Clipboard" > ~/projects/security-scanner/ARCHITECTURE.md
ls -lh ARCHITECTURE.md && git add ARCHITECTURE.md && git commit -m "docs: add v3.0 principal ARCHITECTURE.md" && git push
