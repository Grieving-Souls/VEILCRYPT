# Using `cry` and `crytui`

This guide covers VeilCrypt v1.0.0.

VeilCrypt provides two interfaces to the same operations:

- `cry` is the command line interface, useful for scripts and repeatable commands.
- `crytui` is the interactive terminal interface, useful when you want to fill in the fields on screen.

Both commands are created by the release build:

```sh
cargo build --release
```

Run the binaries from the project directory as `./target/release/cry` and
`./target/release/crytui`, or add `target/release` to your `PATH` to use the shorter names below.
For command syntax, run `cry --help` or `cry <command> --help`.

## First: create keys

Each person creates a key pair. Keep the private key secret and share only the `.pub` file.
The private key is written with private permissions on Unix systems.

```sh
cry keygen --out alice.key
cry keygen --out bob.key
```

Each command writes the private key at the requested path and its public key beside it with
`.pub` appended. For example, Bob shares `bob.key.pub` with Alice. Do not share `bob.key`.
Existing key files are not replaced unless `--force` is supplied.

### Key creation hints

- Use a clear filename that identifies its owner, such as `alice.key` or `bob.key`. The matching
  public file will be `alice.key.pub` or `bob.key.pub`.
- Run keygen once per person. Keep using that same key pair for later messages; generating a new
  pair creates a different identity and old private keys may still be needed to read older notes.
- Send the `.pub` file to people who need to send you notes. Keep the private `.key` file in a
  private, backed-up location. Anyone who gets it can try to read notes addressed to that key.
- Keygen prints a fingerprint. Compare the fingerprint with the key owner over a trusted channel
  when you need to confirm that a public key really belongs to them.
- If the chosen output path or its `.pub` file already exists, choose a new path. Use `--force`
  only when you intend to replace that pair.

Example: Bob creates and shares `bob.key.pub`; Alice uses it as `--receiver-pub` while embedding
a note. Alice uses `alice.key` as `--sender-key`. Either Alice with `alice.key` or Bob with
`bob.key` can later extract the note, provided they also know the shared passphrase.

## Encrypt and embed a note with `cry`

Put the UTF-8 note in a text file, then give `cry embed` the source image, destination image,
sender's private key and receiver's public key:

```sh
cry embed \
  --input photo.jpg \
  --output note.png \
  --message-file message.txt \
  --sender-key alice.key \
  --receiver-pub bob.key.pub
```

The command prompts for a shared passphrase twice. The sender and receiver must communicate
the same passphrase through a separate, trusted channel. The sender can later extract the note
with `alice.key`; Bob can extract it with `bob.key`.

By default the result is PNG. Choose JPEG output with `--format jpg` when a smaller file is
more useful:

```sh
cry embed --input photo.jpg --output note.jpg --message-file message.txt \
  --sender-key alice.key --receiver-pub bob.key.pub --format jpg
```

Input images can be JPEG, PNG or WebP. The output path must not already exist unless you pass
`--force`.

### Profiles

`--profile` controls how the encrypted data is placed in the image. The default is `invisible`.

| Profile | When to use it |
| --- | --- |
| `invisible` | Best starting point for photographs. It uses textured regions and can reject a smooth image that cannot carry the note this way. |
| `strong` | For screenshots, documents and smooth images. It can carry data in flat areas, where changes may be visible. |
| `whatsapp` | Experimental higher-redundancy mode for lossy messaging-app conversion. It reduces capacity and does not guarantee recovery. |

For example, to use the strong profile:

```sh
cry embed --input screenshot.png --output note.png --message-file message.txt \
  --sender-key alice.key --receiver-pub bob.key.pub --profile strong
```

If `invisible` reports insufficient capacity, try a larger or more textured image, shorten the
note, or choose `strong`. `cry inspect --input image` reports estimated capacity for all three
profiles before embedding.

### Choosing and preparing an image

- Use a photo with plenty of natural detail, such as foliage, fabric, buildings or textured
  scenery, for the `invisible` profile. Smooth skies, blank walls, plain backgrounds and simple
  screenshots provide fewer places to carry data.
- Larger images usually have more capacity. Run `cry inspect --input photo.jpg` first to check
  dimensions and estimated capacity. Capacity is for compressed message bytes, so text often
  fits better than already-compressed files of the same size.
- JPEG, PNG and WebP are accepted as input. PNG is the default output because it preserves the
  embedded carrier without another lossy encode. `--format jpg` makes a smaller JPEG at quality
  97, but introduces another lossy encoding step.
- Keep the original dimensions and aspect ratio. Do not crop, resize, rotate, blur, sharpen or
  apply filters after embedding. Image apps and social networks may also recompress or transform
  uploaded pictures, which can prevent recovery.
- For messaging apps, `--profile whatsapp` is experimental and cannot guarantee recovery after
  the app transforms the image. Sending the output as a document/file instead of as a photo gives
  the carrier a better chance of staying intact.
- `cry embed` verifies its output by reading it back before writing the file. Keep the resulting
  output image as-is and test recovery with the intended recipient before relying on a sharing
  route.

For example, inspect a candidate and then embed using the default invisible profile:

```sh
cry inspect --input candidate.jpg
cry embed --input candidate.jpg --output carrier.png --message-file message.txt \
  --sender-key alice.key --receiver-pub bob.key.pub
```

The image is a carrier, not a guarantee of secrecy by itself: the note is encrypted, but the
presence of hidden data may be detectable by statistical analysis. See the [security guidance](SECURITY.md)
and [measured recovery limits](MEASUREMENTS.md) before choosing how to share a carrier.

## Recover the note

Use the carrier image, either recipient's private key, and the shared passphrase:

```sh
cry extract --input note.png --key bob.key
```

Without `--out`, the recovered bytes go to standard output. To save them to a file:

```sh
cry extract --input note.png --key bob.key --out recovered.txt
```

On Unix, the output file is created with private permissions. Existing files are not overwritten
unless `--force` is supplied. A wrong key, wrong passphrase or damaged carrier produces an error;
the command does not print partial recovered text.

## Inspect an image

Inspection reports image dimensions, payload positions, estimated message capacity and whether a
VeilCrypt bootstrap is present. It does not decrypt or print a note.

```sh
cry inspect --input photo.jpg
```

## Passphrases and scripting

In a terminal, `cry` prompts without echoing the passphrase. When standard input is not a
terminal, it reads one passphrase line from standard input. For example:

```sh
printf '%s\n' "$PASSPHRASE" | cry extract --input note.png --key bob.key
```

You can instead read from an inherited file descriptor with `--passphrase-fd N`. For example,
if descriptor 3 is already open for the passphrase:

```sh
cry extract --input note.png --key bob.key --passphrase-fd 3
```

Do not put passphrases in command arguments or environment variables. `--message-file` reads the
message from a UTF-8 file; without it, `cry embed` reads the message from standard input.

## Use the interactive `crytui`

[See the animated CryTUI preview](crytui-preview.gif) for the menu and action screens.

Start the terminal interface:

```sh
crytui
```

The menu offers key generation, embedding, extraction and inspection. Open an action with its
number (`1` keygen, `2` embed, `3` extract, `4` inspect), or move around the menu with the arrow
keys and press `Enter`. Press `5` or `q` to quit.

In a form:

- Use `Tab` / `Shift+Tab` or `Down` / `Up` to move between fields.
- Type to enter text. `Left` / `Right` move the cursor in text fields.
- For the profile and output format selectors, `Left` / `Right` change the selection.
- For overwrite options, `Space` or `Left` / `Right` toggles the checkbox.
- Press `Enter` to run the operation. After a result appears, press `Enter` to return to the menu.
- Press `Esc` to return to the menu. `Ctrl+C` quits when no operation is running.
- Mouse users can click menu actions and fields, and use the on-screen action buttons.

The keygen form asks for the private-key output path and an overwrite option. The embed form
asks for source image, output image, sender private key, receiver public key, message text file,
passphrase and confirmation, profile, output format and overwrite option. The extract form asks
for the carrier image, private key, optional output file, passphrase and overwrite option. The
inspect form asks for an image path.

`crytui` uses PNG output and the `invisible` profile by default. It asks you to confirm an
embedding passphrase and masks passphrase fields. It clears its passphrase fields when an
operation starts or you leave the form. Recovered output is shown in the result panel unless an
output file path was supplied.

## More detail

- [Security guidance](SECURITY.md)
- [Measured image recovery and capacity](MEASUREMENTS.md)
- [Carrier format specification](FORMAT-v3.md)
