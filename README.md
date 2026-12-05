# xdc4ssh

Enables OpenSSH Server on Windows Server 2016 / 2019 / 2022 / 2025 and installs SSH public keys.

## Run

In an elevated PowerShell (Run as Administrator):

```powershell
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'
irm https://raw.githubusercontent.com/smdmn/xdc4ssh/main/xdc4ssh.ps1 | iex
```

## What it does

1. Detects the OS. Server 2016 gets the Win32-OpenSSH MSI from GitHub; 2019 / 2022 / 2025 use the built-in Windows capability.
2. Starts `sshd` and sets it to Automatic.
3. Enables or creates the inbound firewall rule for TCP 22, for the Domain and Private profiles plus the profile the server's network is on now (warns if that is Public).
4. Sets PowerShell as the default SSH shell.
5. Installs the keys in `$DefaultKeys` (top of the script) automatically, then prompts for more. Keys go to `C:\ProgramData\ssh\administrators_authorized_keys` (admin accounts) or the user's `~\.ssh\authorized_keys`, with the permissions sshd requires.
6. Prints a summary that checks the server can actually be reached: sshd listening, the rule covering every active network profile, and no block rule on port 22.

Password authentication is left enabled. Disable it in `C:\ProgramData\ssh\sshd_config` (`PasswordAuthentication no`) once key login works.
