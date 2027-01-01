# Set up a PC with agentbox

This page is for a coding agent. You run on your owner's computer, and you help them turn another PC into an agentbox, a home for AI coding agents. On this page "the PC" is always that other machine.

The install erases one whole disk of the PC. The owner picks that disk on the PC's own screen.

## Rules

1. **Look first.** Change nothing before the owner says "go" in step 3.
2. **Never see a secret.** Secrets are each password and passphrase, the disk key (48 digits), and these files: `recovery.key`, `admin.hash`, `seed/user-data` and `agentbox.iso`. Don't open, print, copy or ask for any of them. What you read goes to your model's provider and stays in your log.
3. **The owner runs each command that asks for a password**, `sudo` too, and the one that writes the stick. They run it in a terminal window of their own, not through you. Give them the whole command with every placeholder filled in, and wait for their answer.
4. **Follow only this page and `PROBLEMS.md` beside it.** They belong to this release. A page on the web may belong to another one.
5. **When something goes wrong, look it up in `PROBLEMS.md`.** If it isn't there, stop and tell the owner what you saw. Don't leave out a check. Never use `--dev` or `--no-passphrase`.

Start each step with "Step N of 10", and say what the owner has to do in it.

Words in capital letters are placeholders. `FOLDER` is the folder that holds this page.

## Step 1: look

Go to `FOLDER` and run:

```sh
uname -sm
./agentbox version
for t in curl ssh ssh-keygen ssh-keyscan xorriso; do command -v $t || echo "$t: missing"; done
df -h .
ls -l ~/.ssh ~/agentbox-keys
```

| Look at | What you need |
|---|---|
| `version` | A release number. If it says `dev`, this is no published release: stop. |
| The five tools | All of them. Step 4 installs what is missing. |
| Free space | 7 GB or more in `FOLDER` |
| `~/.ssh` | A `.pub` file for which `ssh-keygen -lf` prints `(ED25519)`. That file is `KEY.pub` from now on. If there is none, step 4 makes one. If there are more, ask the owner which one. |
| `~/agentbox-keys` | It should not exist. If it does, its keys may belong to another box. Leave it alone, and use another new folder name in every command below. |

Then ask the owner to plug in the USB stick, and list the sticks:

- macOS: `diskutil list external physical`
- Linux: `lsblk -d -o NAME,SIZE,TRAN,MODEL,SERIAL` (a stick has `usb` under `TRAN`)

## Step 2: ask

Ask the owner all of this in one message:

1. Does the PC have an Intel or AMD processor, or an Arm one? Nearly every PC has Intel or AMD.
2. Is there anything on the PC's disks that you want to keep? You have to copy it to another place before step 7.
3. May I erase this stick? Name its size and model. It needs 4 GB or more.
4. Does the PC have a screen, a keyboard, and a network cable to your router? The install can't use Wi-Fi.

If the answer to the last question is no, stop.

## Step 3: show the plan

Show one plan with all of these points. Use the real names and sizes that you found.

- **Erased:** the whole stick, and one whole disk of the PC with every system and file on it. The owner picks that disk on the PC's screen in step 7.
- **Copied to the PC:** `KEY.pub`, so that this computer can log in, and a hash of the password that the owner will choose. Nothing else from this computer.
- **Downloaded:** Ubuntu's installer, about 3 GB, from Ubuntu's own server. `agentbox` checks it.
- **Installed on this computer:** the missing tools, each by name.
- **New files that stay:** the folder `~/agentbox-keys`, and a few lines about the PC in `~/.ssh/known_hosts`.
- **New files that step 10 deletes:** `seed`, `agentbox.iso`, `box.hostkey` and Ubuntu's installer in `FOLDER`.
- **What the owner does:** choose a passphrase and a password, write the stick, start the PC from it, pick the disk, and read an address from the PC's screen.
- **Encryption:** if the PC has a TPM 2.0 chip, its disk is encrypted, and the PC unlocks it by itself at each start. That protects a disk that someone takes out, but not a PC that someone steals. Without that chip the disk is not encrypted. The PC's screen says which it is before anything is erased.
- **State of agentbox:** it is early alpha.

Then ask for a "go", and do nothing before you have it. If a later step needs something that isn't in the plan, show it and ask again.

## Step 4: tools and keys

1. Install the missing tools. On macOS run `brew install xorriso`. On Linux the owner runs `sudo apt install xorriso`, or their system's own command for it.
2. If there is no `KEY.pub`, the owner runs `ssh-keygen -t ed25519`.
3. The owner runs these three lines in their own terminal:

```sh
cd FOLDER
./agentbox recovery keygen --out ~/agentbox-keys
./agentbox password-hash > ~/agentbox-keys/admin.hash
```

Tell the owner this before they start:

- The second line asks twice for a new passphrase. It protects the recovery key, which opens the PC's disk if the PC can't do that by itself any more. Write the passphrase on paper. Nobody can reset it.
- The third line asks twice for a new password. It belongs to `boxadmin`, the PC's admin user, and it is for the PC's own screen and for `sudo`. Take a strong one.
- The screen doesn't show what they type.

Ask the owner to send you the line that starts with `recovery.pub SHA-256:`. It is no secret.

Check the result without opening a file. `ls -l ~/agentbox-keys` must list `recovery.key`, `recovery.pub`, and `admin.hash` with 61 bytes. If `admin.hash` is empty, the owner runs the third line again.

## Step 5: make the image

```sh
./agentbox seed --encryption auto \
  --ssh-key "$(cut -d' ' -f1,2 KEY.pub)" \
  --password-hash-file ~/agentbox-keys/admin.hash \
  --recovery-pub ~/agentbox-keys/recovery.pub \
  --out seed --usb agentbox.iso
```

For a PC with an Arm processor, add `--arch arm64` to the last line.

This downloads the 3 GB. If your commands have a time limit, run it in the background. If the download breaks off, run the same command again: it goes on where it stopped.

The command must end with exit status 0. Then compare these lines:

| Line in its output | Must be the same as |
|---|---|
| `release: agentbox ...` | the number from `./agentbox version` |
| `approver #1: ... SHA256:...` | the `SHA256:` value that `ssh-keygen -lf KEY.pub` prints |
| `recovery.pub SHA-256: ...` | the line that the owner sent you in step 4 |

If one of them differs, a file has changed: stop, and tell the owner. The two warnings about `auto` and `tpm2` are expected. Your plan has them under "Encryption".

## Step 6: write the stick

List the sticks again as in step 1, because a stick can have a new name by now. Take the one with the size and model from your plan. If two look the same, ask the owner to unplug the other one.

Give the owner the command for this computer, with `FOLDER` and the stick's name filled in. Say with it: **"This erases the whole stick, and nothing asks again."** Name the stick, its size and its model.

macOS, for the stick `/dev/diskN`:

```sh
cd FOLDER && diskutil unmountDisk /dev/diskN && sudo dd if=agentbox.iso of=/dev/rdiskN bs=4m && sudo cmp -n $(wc -c < agentbox.iso) agentbox.iso /dev/rdiskN && echo "The stick is good." && diskutil eject /dev/diskN
```

Linux, for the stick `/dev/sdX`:

```sh
cd FOLDER && sudo dd if=agentbox.iso of=/dev/sdX bs=4M conv=fsync status=progress && sudo cmp -n $(wc -c < agentbox.iso) agentbox.iso /dev/sdX && echo "The stick is good."
```

- It asks for this computer's password and then takes some minutes. On a Mac it shows nothing meanwhile.
- On Linux, `lsblk /dev/sdX` may show a mount point for a partition of the stick. The owner runs `sudo umount` on that partition first.
- A Mac may say that it can't read the disk. The owner clicks Ignore, never Initialize.
- The last line must be `The stick is good.` On a Mac, one line from `diskutil` follows it.

## Step 7: install the PC

The owner does this step at the PC, away from you. Give them the whole list first:

1. Switch the PC off. Plug in the stick and the network cable.
2. Switch the PC on and tap the key for its boot menu until the menu shows. The key is often F12, F11, F10, F9, F8 or Esc, and the first screen usually names it.
3. Pick the stick. If the menu has it twice, pick the line that starts with `UEFI:`.
4. Wait for the list of disks. That can take a few minutes. It shows a disk's size as the maker prints it: what Windows calls 238 GB is 256 GB here.
5. Read the lines about encryption. Then type the last 4 or more characters of the serial number of the disk to erase, and press Enter. **That erases this disk.** Before that nothing is erased, and you can switch the PC off.
6. When the PC starts again by itself, pull the stick out. In test VMs that took about 10 minutes.
7. The screen says that agentbox is setting itself up. Many lines go by. Wait until the last ones say `agentbox is ready.` and how to log in.
8. Send me the address after `boxadmin@`, and the last 8 characters of the line "This PC's SSH key". A photo of the screen is fine too. If you can't see these lines, press Ctrl+Alt+F2.

## Step 8: log in

`ADDRESS` is the address that the owner read from the PC's screen.

```sh
ssh-keyscan -t ed25519 ADDRESS > box.hostkey
ssh-keygen -lf box.hostkey
```

The `SHA256:` value must end with the characters that the owner sent you. If it doesn't, another machine answers at that address: stop. If it does, save the key and check the PC:

```sh
cat box.hostkey >> ~/.ssh/known_hosts
ssh -o BatchMode=yes boxadmin@ADDRESS '
  test -e /var/lib/agentbox/.firstboot-done && echo "setup: done"
  /var/lib/agentbox/current/bin/agentbox status > /dev/null && echo "agentbox: answers"
  test -z "$(systemctl --failed --no-legend --plain)" && echo "services: none failed"
  findmnt -n -o SOURCE / | grep -q "^/dev/mapper/croot" && echo "disk: encrypted" || echo "disk: not encrypted"'
```

It must print all four lines. If ssh says `Permission denied`, your owner's SSH key may have a passphrase. They run `ssh-add` with the path of the key, which is `KEY.pub` without `.pub`, in their own terminal. Then try again.

## Step 9: keep the disk key

If step 8 says `disk: not encrypted`, go on with step 10.

```sh
scp boxadmin@ADDRESS:/bootpart/agentbox/recovery.bin ~/agentbox-keys/
```

This file holds the PC's disk key, and only `recovery.key` with its passphrase opens it. The owner tests that in their own terminal:

```sh
cd FOLDER
./agentbox recovery decrypt --key ~/agentbox-keys/recovery.key --in ~/agentbox-keys/recovery.bin --out - | wc -c
```

It asks for the passphrase from step 4 and prints `48`. Never run this command yourself: without its last part it prints the disk key.

## Step 10: clean up

Delete what nobody needs any more. The first three hold the hash of the password.

```sh
rm -r seed agentbox.iso ~/agentbox-keys/admin.hash box.hostkey ubuntu-26.04.1-live-server-*.iso
```

Then tell the owner:

- **The stick** holds that hash too, and a PC that starts from it offers to install again. Keep it in a safe place. Before you use it for something else, overwrite it: step 6's command with `if=/dev/zero` and `bs=4m count=750` (Linux: `bs=4M`), and without the `cmp` part.
- **The recovery key:** move `recovery.key` and `recovery.bin` off this computer, for example to another stick in a drawer. Keep the passphrase in another place. If the PC's TPM breaks, they are the only way to its data.
- **To log in:** `ssh boxadmin@ADDRESS`. The router may give the PC another address one day. The PC's screen always shows the present one.
- **What comes next:** the first task for an agent, at `https://github.com/dbabi/agentbox/blob/vVERSION/docs/wiki/First-Task.md`, where `VERSION` is the number from step 1. The other guides are beside it.

Last, write a short report for the owner: the PC's model and processor, UEFI or BIOS if they know it, encrypted or not, how long each step took, and each place where one of you got stuck. Leave out addresses, serial numbers and keys. The owner can post it at `https://github.com/dbabi/agentbox/issues`. Don't post it yourself.
