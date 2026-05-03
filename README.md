# 3tui

A simple TUI client integration of the `threema-sdk` in Rust.

The first working piece is **direct Threema ID export import**. It accepts the
80-character ID export string plus password and decrypts the real consumer
identity into:

- Threema ID
- 32-byte client/private key
- derived public key

The import format is implemented from Threema's open-source `libthreema`
`id_backup` module. Both known schemes are supported:

- legacy PBKDF2-HMAC-SHA256 + XSalsa20
- Argon2id + ChaCha20Poly1305

## Clone

```sh
git clone --recursive https://github.com/kodee2k/3tui.git
cd 3tui
```

If you already cloned without submodules:

```sh
git submodule update --init --recursive
```

## Requirements

- Rust toolchain
- Protocol Buffers compiler (`protoc`)

## Run

```sh
cargo run
```

The first run opens the import view. Enter your ID export string and password.

Useful commands in the input line:

- `/import` opens the ID export import dialog
- `/contact THREEMAID Optional Name` adds or updates a contact
- `/group GROUPIDHEX CREATORID Optional Name` adds or selects a local group
- `/group-member THREEMAID Optional Name` adds a member to the selected group
- `/file PATH` sends a file to the selected 1:1 chat
- `/server-group HEX` stores the CSP server group if you know it
- `/discover-server-group` tries to find the CSP server group by logging in
- `/read` marks the selected 1:1 chat as read and sends read receipts
- `/md-import DGKHEX DEVICEIDHEX Optional Label` enables Multi-Device reflection sync with existing MD credentials
- `/md-devices` refreshes the Multi-Device device list
- `/md-status` shows the Multi-Device configuration/connection state
- `/md-clear` disables Multi-Device sync
- `/help` prints the available commands in the chat pane
- `/quit` exits

Consumer text chat is wired through Threema CSP using the local
`libthreema` checkout:

- directory lookup resolves a recipient public key
- a persistent CSP session logs in with the imported client key
- outgoing text payloads are E2E encrypted with libthreema's message encoder
- the UI marks a message sent after the CSP server acknowledgement
- incoming queued messages are unblocked, decrypted, stored, then acknowledged
- incoming senders are added to the contact list automatically
- incoming files/images are downloaded into the configured downloads folder
- received receipts are sent on arrival; read receipts are sent when you select
  a 1:1 chat or run `/read`
- basic group text receive/send is supported for locally configured groups
- incoming messages trigger a terminal bell and best-effort native desktop notification
- Multi-Device/D2M can connect to the mediator, list devices, decrypt/ack
  reflected D2D envelopes, and sync reflected contact/group text, files,
  locations, and sent/read updates into the local chat history

The direct ID export contains the ID and private key, but not the CSP server
group. If it is unknown, the client will try to discover it while connecting;
setting it once with `/server-group HEX` makes future connects faster.

The direct ID export also does not contain the Multi-Device device group key or
device ID. `/md-import` currently expects those existing MD credentials. QR
pairing and full D2D join/EssentialData history import are still the next layer.

By default, config and history are stored in the platform config/data directory.
Set `THREEMA_TUI_HOME` to keep both files in a custom folder.

## Support / Donate

If this tool helped you, consider supporting the project:

| Coin | Address |
| --- | --- |
| BTC | `bc1qx6zepu6sfkvshgdmc4ewu6pk6rpadvpgffpp7v` |
| LTC | `ltc1qv2mefzps2vtjcpwfx8xxdrpplrcvltswm68r7x` |
| XMR | `42Dbm5xg5Nq26fdyzfEU7KBnAJfhi7Cvz5J2ex5CzHXkfKuNEJzYCcmJ1GTbgjFZ5MBx72sdG1G9239Cd6rsZfv4QeDkYJY` |

Made with ❤ by [Empero](https://empero.org).
