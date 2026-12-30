This page lists what can go wrong when you install agentbox on a PC: what you see, what to check, and what to do. A person can use it, and so can a coding agent that follows the playbook. The archive of the [laptop CLI](https://github.com/dbabi/agentbox/blob/main/docs/wiki/Release-Pipeline.md#the-laptop-cli) holds a copy of this page as `PROBLEMS.md`.

- Find the place where you are, then the line that looks like what you see.
- Text in `this type` comes from agentbox and its tests in VMs. No real PC has run agentbox yet. What this page says about boot menus, firmware settings and macOS comes from how those usually work.
- "The PC" is the machine that you install on. "Your computer" is the one where you made the stick.
- If you are a coding agent: never read or ask for a password, a passphrase, the disk key, `recovery.key`, `admin.hash`, `seed/user-data` or `agentbox.iso`. The owner runs each command that asks for a password, or that prints the disk key, in a terminal of their own.

## On your computer

| What you see | What to check | What to do |
|---|---|---|
| minisign says `Signature verification failed`, or its trusted comment doesn't start with `agentbox-cli` | Are both files whole, and from the same release? | Don't run `agentbox`. Download both files again into an empty folder and check again. If it fails again, open an issue. |
| macOS says that it can't check `agentbox` for malware, and doesn't open it | Did a browser download the archive? | Download it with `curl` instead, and check its signature again. |
| `bad CPU type in executable`, or `cannot execute binary file` | Compare `uname -sm` with the name of the archive. | Take the archive for this computer: `darwin-arm64` for a Mac with an Apple chip, `darwin-amd64` for one with an Intel chip, `linux-amd64` or `linux-arm64` for Linux. |
| `xorriso not found` | | macOS: `brew install xorriso`. Debian and Ubuntu: `sudo apt install xorriso`. Then run the same command again. |
| `could not download ubuntu-...: curl: exit status ...` | Is this computer online? Does `df -h .` show 7 GB free? | Run the same command again. It goes on where it stopped. |
| `... is not Ubuntu's installer: its SHA-256 is ...` | The file is damaged, or it is another file with the same name. | Delete that file, and run the same command again. |
| `admin password hash: need what ...` | Is `admin.hash` empty? It is if the two passwords weren't the same. | Run the `password-hash` command again, then the `seed` command. |
| `... already exists; refusing to overwrite recovery key material` | An older key is in that folder. It may belong to a box that runs. | Leave it there. Use another new folder in every command. |
| `Resource busy`, or `Device or resource busy`, from `dd` | Is a partition of the stick mounted? | macOS: run `diskutil unmountDisk` for the stick. Linux: run `sudo umount` for each of its mounted partitions. Then run the command again. |
| `Operation not permitted` from `dd` on a Mac | macOS may not let your terminal app write to a stick. | Open System Settings, Privacy & Security, Full Disk Access, and turn your terminal app on. Start the app again. |
| `No space left on device` from `dd` | The stick is smaller than the image. | Use a stick of 4 GB or more. |
| `agentbox.iso /dev/... differ` | The stick didn't keep what was written to it. | Write it again. If the line comes back, use another stick. |
| A Mac says that it can't read the disk | This is normal: the stick is made for the PC. | Click Ignore. Never click Initialize. |

## The PC doesn't start from the stick

| What you see | What to check | What to do |
|---|---|---|
| The stick isn't in the boot menu | Did `dd` write the image, or was `agentbox.iso` copied to the stick as a file? A copied file doesn't work. | Write the image with `dd`. Try another USB port of the PC, not a hub. In the firmware settings, turn USB boot on and fast boot off. |
| The PC starts its old system | The key for the boot menu came too late. | Start again, and tap the key from the moment that you switch the PC on. |
| A message about Secure Boot, or the boot menu comes back | The firmware may not trust the maker of Ubuntu's boot program. Some PCs come like that. | In the firmware's Secure Boot settings, allow the "Microsoft 3rd Party UEFI CA". Or turn Secure Boot off. |
| `Verification failed: (0x1A) Security Violation` | The PC got a damaged boot program from the stick. | Switch the PC off, and start from the stick again, in another USB port. If the message comes back, write the stick again and compare it, or use another stick. Leave Secure Boot on: it does its job here. |
| Ubuntu's installer asks for a language | The stick holds Ubuntu's own installer, not `agentbox.iso`. | Switch the PC off. Write `agentbox.iso` to the stick. Don't install from these screens. |

## The PC asks which disk to erase

Nothing is erased while this question is on the screen. To stop, switch the PC off.

| What you see | What to check | What to do |
|---|---|---|
| Your disk isn't in the list | Is it a USB disk? The list never has those. | Build the disk into the PC. If it is inside already, look for RAID, RST or VMD in the firmware's storage settings, and choose AHCI. A Windows on that PC may not start any more after that. |
| `no serial number: cannot be used` beside your disk, or `no internal disk has a serial number that the installer can use` | The disk doesn't say its serial number, or says it in characters that agentbox can't use. | Use another disk. |
| `No serial number in this list ends with ...` | Compare what you typed with the list. Is it the end of the number? | Type it again. |
| `More than one serial number ends with ...` | | Type more characters of the number. |
| `Two disks have the serial number ...` | | Switch the PC off, unplug one of the two, and start again. |
| `The disk will NOT be encrypted` | The PC has no TPM 2.0, or its firmware has it turned off. | If you want encryption, switch the PC off. Turn the TPM on in the firmware settings: its name can be TPM, PTT or fTPM. Then start from the stick again. |
| `the screen's keyboard gave no answer` | Someone pressed Ctrl-D. | Switch the PC off and start from the stick again. |
| Keys do nothing | | Use a wired keyboard, in another USB port. |

## During the install

After an error the installer offers a shell. `journalctl -b | grep agentbox:` shows agentbox's own messages there. The whole log can hold the hash of your password, so don't post it.

| What you see | What to check | What to do |
|---|---|---|
| `agentbox: a package download failed; start the install again` | Does the PC have its network cable, and does the router have internet? | Start the PC from the stick again. If the line comes back, wait two hours: an update of Ubuntu's archive can take more than one. |
| `agentbox: the install failed at <step>`, then `An error occurred. Press enter to start a shell` | Lines that start with `agentbox: apt:` are the errors of Ubuntu's package tool. | Press Enter. Read `journalctl -b` and the logs in `/var/log/installer/`. |
| After the restart, the PC asks again which disk to erase, or installs again | Is the stick still in the PC, and does USB come first in the boot order? | Switch the PC off and pull the stick out. Then switch it on again. |
| `agentbox: no TPM2 (/dev/tpmrm0): enable it in firmware or use --encryption=none` | The seed asks for encryption with a TPM, and the PC has none. Nothing was written. | Turn the TPM on in the firmware settings, or make the image again with `--encryption none`. |

These lines come only from a seed that names the disk with `--disk-serial`. In each case nothing was written:

| What you see | What to check | What to do |
|---|---|---|
| `agentbox: --disk-serial <S> matched 0 disks, need exactly 1` | Run `journalctl -b \| grep 'agentbox: disk'` in the installer's shell. It shows the serial number of each disk. | Make the image again with the right number, or without `--disk-serial`. |
| `agentbox: --disk-serial <S> matched 2 disks, need exactly 1` | Two disks have the same serial number. | Unplug one of them. |
| `agentbox: <by-id path> also contains <S> (curtin matches by-id substrings)` | The name of another disk contains that number. | Unplug that disk. |

## The first start

| What you see | What to check | What to do |
|---|---|---|
| `agentbox is setting itself up` for more than 15 minutes | Log in at the PC as `boxadmin`, with the admin password. Run `sudo journalctl -u agentbox-firstboot`. | Look for one of the lines below. The PC tries again by itself every minute, so a repaired network is enough. |
| Other text covers `agentbox is ready.` or the address | | Press Ctrl+Alt+F2. A second login screen shows both. Ctrl+Alt+F1 goes back to the first one. |
| `Could not resolve host`, or `Failed to connect`, in that log | Is the network cable in? Does `ip -4 -br addr` show an address beside the network card? | Repair the network, and wait a minute. |
| `agentbox-firstboot: release sha256 <h> does not match the seed's <pin>; nothing installed` | The file at the release's address isn't the one that the seed names. | A published release: open an issue. Your own release: host the exact file that `make release` built for this seed. |
| `agentbox-firstboot: release signature does not verify with the seed's minisign key; nothing installed` | The `.minisig` beside the release doesn't fit the key in the seed. | A published release: open an issue. Your own release: host the `.minisig` from the same `make release` run. |

## Log in from your computer

| What you see | What to check | What to do |
|---|---|---|
| No address after `boxadmin@` on the PC's screen | Is the network cable in? Does the router give out addresses (DHCP)? | Repair the network. The screen shows the address by itself. |
| `Connection timed out`, or `No route to host` | Is your computer in the same network? A guest Wi-Fi or a VPN can be in the way. Is the address the one on the PC's screen now? | Use the same network. The PC takes SSH only from private addresses, such as `192.168.x.x` and `10.x.x.x`. If your network has others, make the image again with `--ssh-from`. |
| `Permission denied (publickey)` | Is the user name `boxadmin`? Does your SSH key have a passphrase? | Run `ssh-add` with the path of your key, then try again. |
| `REMOTE HOST IDENTIFICATION HAS CHANGED` | Did you install this PC again, or did another machine have this address before? | Compare the key that ssh shows with "This PC's SSH key" on the PC's screen. If they are the same, run `ssh-keygen -R` with the address and log in again. |
| ssh shows another key than the PC's screen | Another machine answers at that address. | Don't log in. Check the address on the PC's screen. |

## Later starts of an encrypted PC

A question for the disk's passphrase shows for a few seconds at each start. Don't type anything: the PC unlocks the disk by itself.

| What you see | What to check | What to do |
|---|---|---|
| With `tpm2`: the question stays, and the PC restarts about every 8 minutes | The TPM didn't unlock the disk. That happens when the TPM was cleared, or when the mainboard is a new one. | Type the disk key, as below. |
| With `tpm2+tang`: the question stays, and the PC restarts about every 8 minutes | Is the Tang server on, and can the PC reach it? | Start the Tang server, and the PC unlocks the disk by itself. If that doesn't help, type the disk key, as below. |

The disk key is a number of 48 digits. To see it, run this in your own terminal, on the computer that has `recovery.key`. It asks for the passphrase of `recovery.key`.

```sh
./agentbox recovery decrypt --key ~/agentbox-keys/recovery.key --in ~/agentbox-keys/recovery.bin --out -
```

If you never copied `recovery.bin`, it is still on the PC's disk: on partition 2, which isn't encrypted, at `agentbox/recovery.bin`.

## Nothing here fits

Open an issue at `https://github.com/dbabi/agentbox/issues`. Say in which step you were, and copy the message from the screen. Add the PC's model, its processor, UEFI or BIOS, and the encryption mode. Never post your keys, `recovery.bin`, `seed/`, or a whole log.
