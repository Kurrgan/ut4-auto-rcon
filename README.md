# AutoRcon

A server plugin for Unreal Tournament 4 (build 3525360, Linux dedicated server). Listed admins get rcon when they join,
as if they had typed `rconauth <password>`. It works in the hub lobby and in matches. Players need nothing.

## Install

1. Put the `AutoRcon` folder in `LinuxServer/UnrealTournament/Plugins/`.
2. Make sure the server has an rcon password (`Engine.ini`, `[/Script/UnrealTournament.UTGameEngine]`, `RconPassword=`).
3. Add this to `LinuxServer/UnrealTournament/Saved/Config/Mod.ini`, with one `Admin` line per admin:

   ```ini
   [AutoRcon]
   AuthMode=Either
   Admin=<name>,<account id>
   ```

4. Restart the hub. The log says `LogAutoRcon: AutoRcon 0.1.0 loaded`.

Listing admins by account ID is the recommended setup: the admin has nothing to set up. Later changes to `[AutoRcon]`
need no restart: the file is read at every join.

## Settings

| `AuthMode` | An admin is recognised by |
|---|---|
| `Either` (default) | the account ID or the key, one is enough |
| `Id` | the account ID |
| `Key` | the key, on any account |
| `Both` | the account ID and the key together, from the same `Admin` line |

An `Admin` line can hold an ID, the hash of a key, or the two:

```ini
Admin=<name>,<account id>
Admin=<name>,<sha256 of key>
Admin=<name>,<account id>,<sha256 of key>
```

`<name>` is optional and is not checked against anything, including the player's name in the game. It only labels the
admin in the log. To leave it out, keep the comma: `Admin=,<account id>`.

## Keys (optional)

A key works on any account the admin uses.[^key] Make a key and its hash:

```bash
key=$(openssl rand -hex 32); echo "key:  $key"; echo "hash: $(printf %s "$key" | sha256sum | cut -d' ' -f1)"
```

The hash goes in the server's `Mod.ini`. The admin puts the key in their own game's `Game.ini`
(`Documents/UnrealTournament/Saved/Config/WindowsNoEditor/`) while the game is closed:

```ini
[DefaultPlayer]
AdminKey=<key>
```

## Tests

`python3 -B tests/run_tests.py` checks the matching rules (needs clang). `release/make_zip.py` packs a finished build.

## License

MIT, see `LICENSE`.

[^key]: The game sends the key to every server the admin joins, so give each admin their own key and replace it if it
    may have leaked.
