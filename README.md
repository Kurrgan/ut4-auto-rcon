# AutoRcon

A server plugin for Unreal Tournament 4 (build 3525360, Linux dedicated server). Listed admins get rcon when they join,
as if they had typed `rconauth <password>`. It works in the hub lobby and in matches. Players need nothing.

## Install

1. Put the `AutoRcon` folder in `LinuxServer/UnrealTournament/Plugins/`.
2. Make sure the server has an rcon password (`Engine.ini`, `[/Script/UnrealTournament.UTGameEngine]`, `RconPassword=`).
3. Add this to `LinuxServer/UnrealTournament/Saved/Config/Mod.ini`:

   ```ini
   [AutoRcon]
   AuthMode=Both
   Admin=<name>,<account id>,<sha256 of key>
   ```

4. Restart the hub. The log says `LogAutoRcon: AutoRcon 0.1.0 loaded`.

Use one `Admin` line per admin. Later changes to `[AutoRcon]` need no restart: the file is read at every join.

| `AuthMode` | An admin is recognised by |
|---|---|
| `Id` | the account ID |
| `Key` | the key, on any account |
| `Both` (default) | either one |

The name is only for the log. An admin can have just one of the two: `Admin=Ann,<account id>` or
`Admin=Ann,<sha256 of key>`. The plugin tells them apart by length.

## Keys

Make a key and its hash:

```bash
key=$(openssl rand -hex 32); echo "key:  $key"; echo "hash: $(printf %s "$key" | sha256sum | cut -d' ' -f1)"
```

The hash goes in the server's `Mod.ini`. The admin puts the key in their own game's `Game.ini`
(`Documents/UnrealTournament/Saved/Config/WindowsNoEditor/`) while the game is closed:

```ini
[DefaultPlayer]
AdminKey=<key>
```

## Know the risks

- **An account ID is not proof.** The server does not verify it and every player can see it, so someone with a modified
  game could pretend to be a listed ID and get full rcon. `Key` mode avoids this.
- **The game sends the key to every server the admin joins.** Give each admin their own key, and replace it if it may
  have leaked.
- The key shows up in server logs if `LogNet` is raised above its default level.

## Tests

`python3 -B tests/run_tests.py` checks the matching rules (needs clang). `release/make_zip.py` packs a finished build.
