# Records the push scenes of the demo GIF against a real `gateway serve`.
# Run it through scripts/demo-gif/run.sh, which exports DEMO_DIR (and sets up
# the demo dir with setup.sh). Only AWS's published example values appear.
Output docs/media/push.gif

Set Shell bash
Set FontSize 16
Set Width 1100
Set Height 700
Set Padding 20
Set TypingSpeed 20ms
Set Theme "Dracula"

Hide
Type 'source "$DEMO_DIR/env" && cd "$DEMO_DIR/work/api" && clear'
Enter
Sleep 1s
Show

Type "# 1. A clean commit is scanned and released"
Enter
Type `printf 'package main\n' > main.go`
Enter
Type 'git add . && git commit -qm "add main" && git push -q origin main'
Enter
Sleep 2.5s
Type 'git -C "$UPSTREAM" log --oneline'
Enter
Sleep 1.5s
Hide
Type "clear"
Enter
Show

Type "# 2. AWS's documented example secret key, committed by mistake"
Enter
Type `printf 'const awsSecretAccessKey = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"\n' > config.go`
Enter
Type 'git add . && git commit -qm "add config" && git push -q origin main'
Enter
Sleep 4.5s
Hide
Type "clear"
Enter
Show

Type "# 3. Read it from the environment instead, amend, push again"
Enter
Type `printf 'var awsSecretAccessKey = os.Getenv("AWS_SECRET_ACCESS_KEY")\n' > config.go`
Enter
Type 'git commit -q --amend -a --no-edit && git push -q origin main'
Enter
Sleep 2s
Type 'git -C "$UPSTREAM" log --oneline'
Enter
Sleep 1.5s
Hide
Type "clear"
Enter
Show

Type "# 4. Only the example access key id: held for a reviewer"
Enter
Type `printf 'aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n' > aws.ini`
Enter
Type 'git add . && git commit -qm "add aws.ini" && git push -q origin main'
Enter
Sleep 4s
